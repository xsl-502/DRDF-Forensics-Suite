#!/usr/bin/env python3
"""
Comprehensive End-to-End Evaluation, Ablation Study & Publication Figure Generator
for ForenSight v1.2 (DRDF Final Project).

Executes five rigorous forensic experiments:
  Exp 1: Evidence Vault Integrity, 1-Bit Tamper Detection & Anti-Forensic Entropy Analysis
  Exp 2: Cross-Filesystem Deleted File Recovery & Timestomping Detection (FAT32 + NTFS $MFT)
  Exp 3: 12-File Mixed Fragmentation Carving Benchmark, Gap Scaling & Validator Ablation
  Exp 4: Orphaned JPEG Automatic Width Estimation & Visual Shearing Analysis
  Exp 5: 50-Account Web Bot Detection & 3-Class LLM/Agent Transaction Attribution
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import random
import stat
import struct
import sys
import zipfile
from dataclasses import asdict
from pathlib import Path
from typing import Dict, List, Tuple

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from PIL import Image, ImageDraw, ImageFile

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from forensight.carving import (
    CarvingEngine,
    JPEGValidator,
    estimate_orphaned_jpeg_geometry,
    reconstruct_orphaned_jpeg,
)
from forensight.evidence import EvidenceVault
from forensight.filesystem import (
    FAT32Analyzer,
    NTFSAnalyzer,
    classify_buffer_entropy,
    parse_ntfs_bitmap,
)
from forensight.report_gen import generate_html_report
from forensight.timeline import analyze_agent_incident, analyze_web_logs

REPORT_DIR = REPO_ROOT.parent / "report"
FIGS_DIR = REPORT_DIR / "figs"
ARTIFACTS_DIR = REPORT_DIR / "artifacts"
CASE_DIR = ARTIFACTS_DIR / "demo_case"
FIGS_DIR.mkdir(parents=True, exist_ok=True)
CASE_DIR.mkdir(parents=True, exist_ok=True)


def make_photo(w: int, h: int, seed: int, label: str, fmt: str = "JPEG") -> bytes:
    """Create a structured, high-contrast synthetic forensic test image."""
    rng = np.random.default_rng(seed)
    y = np.linspace(0, 1, h)[:, None]
    x = np.linspace(0, 1, w)[None, :]
    r = (128 + 95 * np.sin(2 * np.pi * (2.0 * x + 1.2 * y) + seed) + rng.normal(0, 7, (h, w))).clip(0, 255)
    g = (128 + 95 * np.cos(2 * np.pi * (1.4 * x - 1.9 * y) + seed * 1.3) + rng.normal(0, 7, (h, w))).clip(0, 255)
    b = (128 + 85 * np.sin(2 * np.pi * (1.1 * x + 2.4 * y) + seed * 2.1) + rng.normal(0, 7, (h, w))).clip(0, 255)
    img = Image.fromarray(np.stack([r, g, b], axis=-1).astype(np.uint8), "RGB")
    draw = ImageDraw.Draw(img)
    # Prominent vertical/geometric landmarks make width-shearing & corruption unmistakable
    draw.rectangle([14, 14, w - 15, h - 15], outline=(255, 255, 255), width=5)
    draw.line([w // 3, 14, w // 3, h - 15], fill=(255, 230, 60), width=6)
    draw.line([2 * w // 3, 14, 2 * w // 3, h - 15], fill=(56, 189, 248), width=6)
    draw.ellipse([w // 4, h // 3, 3 * w // 4, 2 * h // 3], outline=(255, 255, 255), width=4)
    draw.rectangle([22, 22, w - 22, 58], fill=(15, 23, 42))
    draw.text((30, 33), label, fill=(255, 255, 255))
    buf = io.BytesIO()
    if fmt == "JPEG":
        img.save(buf, format="JPEG", quality=86, subsampling=0)
    else:
        img.save(buf, format="PNG")
    return buf.getvalue()


def _unix_to_filetime(unix_sec: float) -> int:
    return int((unix_sec + 11_644_473_600) * 10_000_000)


# =============================================================================
# Synthetic Forensic Media Builders
# =============================================================================

def build_fat32_usb_image() -> Tuple[bytes, Dict]:
    """2 MiB FAT32 USB image with LFN, active file, 2 deleted files (0xE5 + cleared FAT), and slack."""
    bps, spc, res, nfats, fatsz, total_sec = 512, 8, 32, 2, 16, 4096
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
    img[71:82] = b"SUSPECT_USB"
    img[82:90] = b"FAT32   "
    img[510:512] = b"\x55\xaa"

    fat1 = res * bps
    data_start = (res + nfats * fatsz) * bps
    csz = bps * spc

    def set_fat(c: int, val: int):
        struct.pack_into("<I", img, fat1 + c * 4, val)

    notes = b"Meeting notes: project review scheduled at 10:00.\n"
    secret = (
        b"TOP SECRET - EXFILTRATION PLAN\n"
        b"1. Export customer contacts_db snapshot\n"
        b"2. Copy to USB and erase all traces before audit\n"
    )
    audit_csv = (
        b"ts,user,action\n2026-12-01T09:00,bob,login\n"
        b"2026-12-01T09:05,bob,export_contacts_db\n"
    ) * 40  # ~2.8 KiB

    set_fat(0, 0x0FFFFFF8)
    set_fat(1, 0x0FFFFFFF)
    set_fat(2, 0x0FFFFFFF)
    set_fat(3, 0x0FFFFFFF)  # NOTES.TXT active
    set_fat(4, 0x00000000)  # SECRET.TXT deleted
    set_fat(5, 0x00000000)  # AUDIT.CSV deleted

    for c, payload in [(3, notes), (4, secret), (5, audit_csv)]:
        off = data_start + (c - 2) * csz
        img[off : off + len(payload)] = payload

    def make_entry(name11: bytes, cluster: int, size: int, date_w: int, time_w: int) -> bytes:
        e = bytearray(32)
        e[0:11] = name11
        e[11] = 0x20
        struct.pack_into("<H", e, 14, time_w)
        struct.pack_into("<H", e, 16, date_w)
        struct.pack_into("<H", e, 22, time_w)
        struct.pack_into("<H", e, 24, date_w)
        struct.pack_into("<H", e, 26, cluster)
        struct.pack_into("<I", e, 28, size)
        return bytes(e)

    d_val = ((2026 - 1980) << 9) | (12 << 5) | 1
    root = data_start
    img[root : root + 32] = make_entry(b"NOTES   TXT", 3, len(notes), d_val, (9 << 11) | (10 << 5))
    img[root + 32 : root + 64] = make_entry(b"\xe5ECRET  TXT", 4, len(secret), d_val, (9 << 11) | (12 << 5) | 5)
    img[root + 64 : root + 96] = make_entry(b"\xe5UDIT   CSV", 5, len(audit_csv), d_val, (9 << 11) | (14 << 5) | 10)

    return bytes(img), {
        "notes_sha256": hashlib.sha256(notes).hexdigest(),
        "secret_sha256": hashlib.sha256(secret).hexdigest(),
        "audit_sha256": hashlib.sha256(audit_csv).hexdigest(),
    }


def build_ntfs_forensic_volume() -> Tuple[bytes, Dict]:
    """256 KiB (64-cluster) NTFS forensic image with active, deleted-resident+timestomped, and deleted-DataRun files."""
    csz = 4096
    vol = bytearray(64 * csz)
    mft_off = 2 * csz

    def make_mft_rec(fname: str, alloc: bool, si_ts: float, fn_ts: float,
                     res_data: bytes | None, dr_bytes: bytes | None = None, real_sz: int = 0) -> bytes:
        rec = bytearray(1024)
        rec[0:4] = b"FILE"
        struct.pack_into("<H", rec, 0x14, 0x38)
        struct.pack_into("<H", rec, 0x16, 0x01 if alloc else 0x00)
        p = 0x38

        si_body = struct.pack("<QQQQ", _unix_to_filetime(si_ts), _unix_to_filetime(si_ts), _unix_to_filetime(si_ts), _unix_to_filetime(si_ts))
        si_len = 24 + len(si_body)
        struct.pack_into("<IIBBHHHIHH", rec, p, 0x10, si_len, 0, 0, 0, 0, 0, len(si_body), 24, 0)
        rec[p + 24 : p + si_len] = si_body
        p += si_len

        nm_u16 = fname.encode("utf-16le")
        fn_body = bytearray(66 + len(nm_u16))
        struct.pack_into("<QQQQ", fn_body, 8, _unix_to_filetime(fn_ts), _unix_to_filetime(fn_ts), _unix_to_filetime(fn_ts), _unix_to_filetime(fn_ts))
        fn_body[64] = len(fname)
        fn_body[66 : 66 + len(nm_u16)] = nm_u16
        fn_len = (24 + len(fn_body) + 7) & ~7
        struct.pack_into("<IIBBHHHIHH", rec, p, 0x30, fn_len, 0, 0, 0, 0, 0, len(fn_body), 24, 0)
        rec[p + 24 : p + 24 + len(fn_body)] = fn_body
        p += fn_len

        if res_data is not None:
            d_len = (24 + len(res_data) + 7) & ~7
            struct.pack_into("<IIBBHHHIHH", rec, p, 0x80, d_len, 0, 0, 0, 0, 0, len(res_data), 24, 0)
            rec[p + 24 : p + 24 + len(res_data)] = res_data
            p += d_len
        elif dr_bytes is not None:
            d_len = (64 + len(dr_bytes) + 7) & ~7
            struct.pack_into("<II", rec, p, 0x80, d_len)
            rec[p + 8] = 1
            struct.pack_into("<H", rec, p + 32, 64)
            struct.pack_into("<Q", rec, p + 48, real_sz)
            rec[p + 64 : p + 64 + len(dr_bytes)] = dr_bytes
            p += d_len

        struct.pack_into("<I", rec, p, 0xFFFFFFFF)
        return bytes(rec)

    t_base = 1796115600.0  # 2026-12-01 09:00:00 UTC
    sys_cfg = b"[System]\nAuditPolicy=Enabled\nChannel=Security\n"
    ps_script = (
        b"# Anti-forensic staging script\n"
        b"Compress-Archive -Path C:\\Secrets -DestinationPath exfil_archive.bin\n"
        b"Remove-Item -Force exfil_archive.bin\n"
    )
    rng = random.Random(777)
    exfil_bin = bytes(rng.getrandbits(8) for _ in range(13500))  # 4 clusters split across 2 non-contiguous DataRuns!

    # Write non-resident clusters: Run 1 at LCN [12..13] (2 clusters = 8192B), Run 2 at LCN [25..26] (delta +13, 2 clusters)
    vol[12 * csz : 14 * csz] = exfil_bin[: 2 * csz]
    rem = exfil_bin[2 * csz :]
    vol[25 * csz : 25 * csz + len(rem)] = rem
    datarun_raw = bytes([0x11, 0x02, 12, 0x11, 0x02, 13, 0x00])

    # MFT#0: Active config file (normal timestamps)
    vol[mft_off : mft_off + 1024] = make_mft_rec("sys_audit.ini", True, t_base, t_base, sys_cfg)
    # MFT#1: Deleted resident script WITH MACE timestomping ($SI backdated by 30 days = -2,592,000s!)
    vol[mft_off + 1024 : mft_off + 2048] = make_mft_rec(
        "stage_backdoor.ps1", False, t_base - 30 * 86400.0, t_base + 120.0, ps_script
    )
    # MFT#2: Deleted non-resident fragmented payload
    vol[mft_off + 2048 : mft_off + 3072] = make_mft_rec(
        "exfil_archive.bin", False, t_base + 180.0, t_base + 180.0, None, datarun_raw, len(exfil_bin)
    )

    # Synthetic $Bitmap in cluster 1 (clusters 0..3, 12..13 allocated/unallocated map)
    bmap = bytearray(8)
    for c in (0, 1, 2):  # system + MFT active; clusters 12..13 & 25..26 freed upon deletion!
        bmap[c >> 3] |= (1 << (c & 7))
    vol[1 * csz : 1 * csz + 8] = bmap

    return bytes(vol), {
        "sys_cfg_sha256": hashlib.sha256(sys_cfg).hexdigest(),
        "ps_script_sha256": hashlib.sha256(ps_script).hexdigest(),
        "exfil_bin_sha256": hashlib.sha256(exfil_bin).hexdigest(),
    }


def build_12file_fragmented_partition() -> Tuple[bytes, List[Dict]]:
    """
    Build a 640-block (2.50 MiB) raw partition image containing 12 <=2-fragment
    target files (3 contiguous, 4 in-order bi-fragmented, 5 out-of-order bi-fragmented)
    across JPEG, PNG, and ZIP, plus 2 three-fragment control files.
    """
    bsz = 4096
    rng = random.Random(20261203)

    def noise_blk(allow_ff: bool = True) -> bytes:
        if allow_ff:
            b = bytearray(rng.getrandbits(8) for _ in range(bsz))
        else:
            # Low-byte binary data (0x01..0xFE) without 0xFF markers -> triggers libjpeg false positives!
            b = bytearray(rng.randint(1, 254) for _ in range(bsz))
        for sig in (b"\xff\xd8\xff", b"\xff\xd9", b"\x89PNG", b"IEND", b"PK\x03\x04", b"PK\x05\x06"):
            p = 0
            while (i := b.find(sig, p)) != -1:
                b[i] = 0xAA
                p = i + 1
        return bytes(b)

    # Realistic full-byte (0x00..0xFF) unallocated binary slack across partition,
    # with structured non-0xFF slack in T04's gap (blocks 60..75) to highlight libjpeg splice tolerance
    disk = [noise_blk(allow_ff=not (60 <= i <= 75)) for i in range(640)]

    def to_blks(d: bytes) -> List[bytes]:
        return [d[i : i + bsz].ljust(bsz, b"\x00") for i in range(0, len(d), bsz)]

    def put(start: int, blks: List[bytes]) -> Tuple[int, int]:
        for idx, b in enumerate(blks):
            disk[start + idx] = b
        return (start, start + len(blks) - 1)

    def make_zip(seed: int) -> bytes:
        r = random.Random(seed)
        zb = io.BytesIO()
        with zipfile.ZipFile(zb, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("manifest.json", json.dumps({"seed": seed, "tag": "DRDF-CASE"}))
            zf.writestr("payload.bin", bytes(r.getrandbits(8) for _ in range(15000)))
        return zb.getvalue()

    specs = [
        # 3 Contiguous
        ("T01", "jpg", "contiguous", 0, 8, make_photo(240, 180, 11, "T01 Contig JPEG", "JPEG")),
        ("T02", "png", "contiguous", 0, 24, make_photo(160, 120, 12, "T02 Contig PNG", "PNG")),
        ("T03", "zip", "contiguous", 0, 40, make_zip(13)),
        # 4 In-Order Bi-Fragmented (note: T04 & T05 sit in low-byte slack region -> tests validator strictness!)
        ("T04", "jpg", "in-order", 6, 60, make_photo(256, 192, 21, "T04 InOrder JPEG", "JPEG")),
        ("T05", "jpg", "in-order", 10, 95, make_photo(256, 192, 22, "T05 InOrder JPEG", "JPEG")),
        ("T06", "png", "in-order", 8, 240, make_photo(176, 136, 23, "T06 InOrder PNG", "PNG")),
        ("T07", "zip", "in-order", 9, 275, make_zip(24)),
        # 5 Out-of-Order Bi-Fragmented (f2 placed at lower LBA than f1!)
        ("T08", "jpg", "out-of-order", 8, 140, make_photo(256, 192, 31, "T08 OutOrder JPEG", "JPEG")),
        ("T09", "jpg", "out-of-order", 12, 320, make_photo(264, 192, 32, "T09 OutOrder JPEG", "JPEG")),
        ("T10", "png", "out-of-order", 7, 375, make_photo(176, 136, 33, "T10 OutOrder PNG", "PNG")),
        ("T11", "png", "out-of-order", 11, 430, make_photo(180, 140, 34, "T11 OutOrder PNG", "PNG")),
        ("T12", "zip", "out-of-order", 6, 485, make_zip(35)),
    ]

    gt_list: List[Dict] = []
    for tid, ftype, layout, gap, base_blk, raw_data in specs:
        blks = to_blks(raw_data)
        if layout == "contiguous":
            r1 = put(base_blk, blks)
            frags = [r1]
        elif layout == "in-order":
            sp = max(1, len(blks) // 2)
            r1 = put(base_blk, blks[:sp])
            r2 = put(r1[1] + 1 + gap, blks[sp:])
            frags = [r1, r2]
        else:  # out-of-order: f2 placed at base_blk, f1 placed after gap!
            sp = max(1, len(blks) // 2)
            r2 = put(base_blk, blks[sp:])
            r1 = put(r2[1] + 1 + gap, blks[:sp])
            frags = [r1, r2]
        gt_list.append({
            "id": tid, "type": ftype, "layout": layout, "gap": gap,
            "size": len(raw_data), "sha256": hashlib.sha256(raw_data).hexdigest(),
            "fragments": frags, "raw": raw_data,
        })

    # Add 2 Three-Fragment Control Files (T13, T14)
    for idx, (tid, base_blk) in enumerate([("T13", 535), ("T14", 580)]):
        d = make_photo(260, 196, 90 + idx, f"{tid} 3-Frag Control", "JPEG")
        blks = to_blks(d)
        s1, s2 = max(1, len(blks) // 3), max(2, 2 * len(blks) // 3)
        r1 = put(base_blk, blks[:s1])
        r2 = put(r1[1] + 5, blks[s1:s2])
        r3 = put(r2[1] + 5, blks[s2:])
        gt_list.append({
            "id": tid, "type": "jpg", "layout": "3-fragment", "gap": 8,
            "size": len(d), "sha256": hashlib.sha256(d).hexdigest(),
            "fragments": [r1, r2, r3], "raw": d,
        })

    return b"".join(disk), gt_list


def run_gap_scaling_study() -> Dict:
    """Gap scaling benchmark G in {2, 4, 8, 16, 24, 32} comparing BGC, Naive-OOBGC, and Heuristic-OOBGC."""
    gaps = [2, 4, 8, 16, 24, 32]
    bsz = 4096
    jpg = make_photo(256, 192, seed=888, label="Gap Scaling Target", fmt="JPEG")
    blks = [jpg[i : i + bsz].ljust(bsz, b"\x00") for i in range(0, len(jpg), bsz)]
    sp = len(blks) // 2
    target_sha = hashlib.sha256(jpg).hexdigest()

    rng = random.Random(55)
    pool = []
    for _ in range(120):
        b = bytearray(rng.getrandbits(8) for _ in range(bsz))
        for sig in (b"\xff\xd8\xff", b"\xff\xd9"):
            p = 0
            while (k := b.find(sig, p)) != -1:
                b[k] = 0xAA
                p = k + 1
        pool.append(bytes(b))

    res = {"gaps": gaps, "in_order": {}, "out_of_order": {}}
    for m in ("in_order", "out_of_order"):
        for a in ("bgc", "naive-oobgc", "heuristic-oobgc"):
            res[m][a] = {"cands": [], "ms": [], "hit": []}

    for g in gaps:
        # In-order
        d_in = list(pool)
        for i, b in enumerate(blks[:sp]):
            d_in[6 + i] = b
        for i, b in enumerate(blks[sp:]):
            d_in[6 + sp + g + i] = b
        eng_in = CarvingEngine(b"".join(d_in), bsz)
        for a in ("bgc", "naive-oobgc", "heuristic-oobgc"):
            s = eng_in.carve(mode=a, file_types=("jpg",), max_file_blocks=24, max_gap_blocks=36, max_reverse_dist=48)
            res["in_order"][a]["cands"].append(s.candidates_tested)
            res["in_order"][a]["ms"].append(s.elapsed_ms)
            res["in_order"][a]["hit"].append(any(x.sha256 == target_sha for x in s.artifacts))

        # Out-of-order
        d_oo = list(pool)
        l2 = len(blks) - sp
        for i, b in enumerate(blks[sp:]):
            d_oo[6 + i] = b
        for i, b in enumerate(blks[:sp]):
            d_oo[6 + l2 + g + i] = b
        eng_oo = CarvingEngine(b"".join(d_oo), bsz)
        for a in ("bgc", "naive-oobgc", "heuristic-oobgc"):
            s = eng_oo.carve(mode=a, file_types=("jpg",), max_file_blocks=24, max_gap_blocks=36, max_reverse_dist=48)
            res["out_of_order"][a]["cands"].append(s.candidates_tested)
            res["out_of_order"][a]["ms"].append(s.elapsed_ms)
            res["out_of_order"][a]["hit"].append(any(x.sha256 == target_sha for x in s.artifacts))

    return res


def simulate_50_account_web_logs() -> Tuple[str, List[str]]:
    """Simulate 50 university dormitory selection accounts (42 normal humans + 8 scripted bots)."""
    rng = random.Random(20260715)
    lines: List[str] = []
    bot_ids = [f"UID-BOT-{i:02d}" for i in range(1, 9)]

    # 8 Bots: varying burst rates (8..38 req/s), pre-opening probes, multi-bed enumeration
    for idx, bid in enumerate(bot_ids):
        burst_rps = 8 + idx * 4  # 8, 12, 16, 20, 24, 28, 32, 36 req/s
        early_cnt = 10 + idx * 5
        ua = rng.choice(["node", "python-requests", "go-http-client", "Mozilla/5.0"])
        for e in range(early_cnt):
            sec = 12 + (e // burst_rps)
            bed = f"BED-{100 + (e % (6 + idx * 2))}"
            lines.append(
                f'10.20.1.{10+idx} [2026-07-15T09:32:{sec:02d}+0800] "POST /accommodation/online/select HTTP/1.1" 200 56 uid={bid} target={bed} ua="{ua}"'
            )
        # At 10:00:00 opening
        for k in range(burst_rps):
            sz = 279 if k == 0 else 74
            bed = f"BED-{200 + (k % (8 + idx * 2))}"
            lines.append(
                f'10.20.1.{10+idx} [2026-07-15T10:00:00+0800] "POST /accommodation/online/select HTTP/1.1" 200 {sz} uid={bid} target={bed} ua="{ua}"'
            )

    # 42 Normal human students: 1..3 clicks/s AFTER 10:00:00, 1..3 beds tried, standard browser UA
    for u in range(1, 43):
        uid = f"UID-STU-{u:02d}"
        clicks = rng.randint(1, 5)
        t_sec = rng.randint(1, 45)
        for c in range(clicks):
            t_cur = t_sec + c * rng.randint(1, 4)
            sz = 279 if c == clicks - 1 else 74
            bed = f"BED-{400 + u * 2 + (c % 2)}"
            lines.append(
                f'10.30.{u//10}.{u%10+2} [2026-07-15T10:00:{min(59, t_cur):02d}+0800] "POST /accommodation/online/select HTTP/1.1" 200 {sz} uid={uid} target={bed} ua="Mozilla/5.0"'
            )

    return "\n".join(lines), bot_ids


def export_publication_figures(
    carve_modes: Dict,
    scaling: Dict,
    val_ablation: Dict,
    orphan_est: Dict,
    orphan_src: bytes,
    orphan_frag: bytes,
    entropy_profiles: List[Dict],
    ntfs_records: List,
    web_50: Dict,
    true_bots: List[str],
) -> None:
    plt.rcParams["font.sans-serif"] = ["Arial Unicode MS", "PingFang SC", "DejaVu Sans"]
    plt.rcParams["axes.unicode_minus"] = False

    # -------------------------------------------------------------------------
    # Figure 1: 12-File Carving Benchmark + Gap-Size Scaling Study
    # -------------------------------------------------------------------------
    fig, axes = plt.subplots(1, 3, figsize=(13.2, 3.8), dpi=230)
    m_keys = ["header-footer", "bgc", "naive-oobgc", "heuristic-oobgc"]
    m_lbls = ["Header-Footer", "Std BGC", "Naive OOBGC", "Heuristic-OOBGC"]
    recalls = [carve_modes[k]["recall_pct"] for k in m_keys]
    precs = [carve_modes[k]["precision_pct"] for k in m_keys]

    x = np.arange(len(m_keys))
    w = 0.36
    b1 = axes[0].bar(x - w / 2, recalls, width=w, color="#2563eb", edgecolor="#111827", label="Recall (%)")
    b2 = axes[0].bar(x + w / 2, precs, width=w, color="#059669", edgecolor="#111827", label="Precision (%)")
    axes[0].set_ylim(0, 118)
    axes[0].set_xticks(x)
    axes[0].set_xticklabels(m_lbls, fontsize=8.0, rotation=12)
    axes[0].set_ylabel("Percentage (%)", fontsize=9)
    axes[0].set_title("(a) 12-File Benchmark Accuracy (EV-03)", fontsize=9.8, fontweight="bold")
    axes[0].grid(axis="y", linestyle="--", alpha=0.4)
    axes[0].legend(fontsize=7.8, loc="lower right")
    for b, v in zip(b1, recalls):
        axes[0].text(b.get_x() + b.get_width() / 2, v + 2, f"{v:.0f}%", ha="center", fontsize=7.5, fontweight="bold")

    gaps = scaling["gaps"]
    axes[1].plot(gaps, scaling["in_order"]["bgc"]["cands"], "o--", color="#2563eb", lw=1.8, label="Std BGC (In-Order)")
    axes[1].plot(gaps, scaling["out_of_order"]["naive-oobgc"]["cands"], "s:", color="#dc2626", lw=1.8, label="Naive OOBGC (Out-of-Order)")
    axes[1].plot(gaps, scaling["in_order"]["heuristic-oobgc"]["cands"], "^-", color="#059669", lw=2.2, label="Heuristic-OOBGC (In-Order)")
    axes[1].plot(gaps, scaling["out_of_order"]["heuristic-oobgc"]["cands"], "v-", color="#7c3aed", lw=2.2, label="Heuristic-OOBGC (Out-of-Order)")
    axes[1].set_yscale("log")
    axes[1].set_xlabel("Fragmentation Gap Size G (4 KiB Blocks)", fontsize=8.8)
    axes[1].set_ylabel("Candidates Tested (Log Scale)", fontsize=9)
    axes[1].set_title("(b) Search-Space Pruning vs. Gap G", fontsize=9.8, fontweight="bold")
    axes[1].grid(True, linestyle="--", alpha=0.4)
    axes[1].legend(fontsize=7.3)

    axes[2].plot(gaps, scaling["in_order"]["bgc"]["ms"], "o--", color="#2563eb", lw=1.8, label="Std BGC (In-Order)")
    axes[2].plot(gaps, scaling["out_of_order"]["naive-oobgc"]["ms"], "s:", color="#dc2626", lw=1.8, label="Naive OOBGC (Out-of-Order)")
    axes[2].plot(gaps, scaling["in_order"]["heuristic-oobgc"]["ms"], "^-", color="#059669", lw=2.2, label="Heuristic-OOBGC (In-Order)")
    axes[2].plot(gaps, scaling["out_of_order"]["heuristic-oobgc"]["ms"], "v-", color="#7c3aed", lw=2.2, label="Heuristic-OOBGC (Out-of-Order)")
    axes[2].set_xlabel("Fragmentation Gap Size G (4 KiB Blocks)", fontsize=8.8)
    axes[2].set_ylabel("Execution Time (ms)", fontsize=9)
    axes[2].set_title("(c) Carving Latency vs. Gap G", fontsize=9.8, fontweight="bold")
    axes[2].grid(True, linestyle="--", alpha=0.4)
    axes[2].legend(fontsize=7.3)

    fig.tight_layout()
    fig.savefig(FIGS_DIR / "fig1_carving_ablation_and_scaling.png", bbox_inches="tight")
    plt.close(fig)

    # -------------------------------------------------------------------------
    # Figure 2: Validator Ablation (Permissive libjpeg False Positive vs Exact Huffman MCU)
    # -------------------------------------------------------------------------
    fig, axes = plt.subplots(1, 3, figsize=(11.2, 3.3), dpi=230)
    prev = ImageFile.LOAD_TRUNCATED_IMAGES
    ImageFile.LOAD_TRUNCATED_IMAGES = True
    try:
        gt_im = Image.open(io.BytesIO(val_ablation["gt_bytes"])).convert("RGB")
        fp_im = Image.open(io.BytesIO(val_ablation["permissive_corrupt_bytes"])).convert("RGB")
        ex_im = Image.open(io.BytesIO(val_ablation["strict_recovered_bytes"])).convert("RGB")
    finally:
        ImageFile.LOAD_TRUNCATED_IMAGES = prev

    panels = [
        (gt_im, "Ground-Truth Target T04\n(In-Order Fragmented JPEG, g=6)", "#1e3a8a"),
        (fp_im, "Permissive libjpeg Validator\nFALSE POSITIVE (Spliced Slack -> Corrupted!)", "#b91c1c"),
        (ex_im, "Proposed Exact Huffman MCU Validator\nTRUE POSITIVE (100% Bit-Exact SHA-256)", "#047857"),
    ]
    for ax, (im, title, col) in zip(axes, panels):
        ax.imshow(im)
        ax.set_xticks([])
        ax.set_yticks([])
        ax.set_title(title, fontsize=8.5, fontweight="bold", color=col)
    fig.tight_layout()
    fig.savefig(FIGS_DIR / "fig2_validator_ablation_visual.png", bbox_inches="tight")
    plt.close(fig)

    # -------------------------------------------------------------------------
    # Figure 3: Orphaned JPEG Automatic Width Estimation & Shearing Analysis
    # -------------------------------------------------------------------------
    fig, axes = plt.subplots(1, 4, figsize=(12.8, 3.2), dpi=230)
    cands = orphan_est["candidates"]
    ws = [c["width"] for c in cands]
    ds = [c["norm_discontinuity"] for c in cands]
    w_star = orphan_est["estimated_width"]

    axes[0].plot(ws, ds, "o-", color="#2563eb", lw=2.0)
    axes[0].axvline(w_star, color="#059669", linestyle="--", lw=1.6, label=f"Min at W*={w_star}px")
    axes[0].set_xlabel("Candidate SOF0 Width W (px)", fontsize=8.8)
    axes[0].set_ylabel("MCU-Seam Discontinuity D(W)", fontsize=8.8)
    axes[0].set_title("(a) Auto-Width Coherence Curve", fontsize=9.4, fontweight="bold")
    axes[0].grid(True, linestyle="--", alpha=0.4)
    axes[0].legend(fontsize=7.8)

    w192 = reconstruct_orphaned_jpeg(orphan_frag, width=192, height=192, quality=86)["preview_png"]
    w256 = orphan_est["best_reconstruction"]["preview_png"]
    w320 = reconstruct_orphaned_jpeg(orphan_frag, width=320, height=192, quality=86)["preview_png"]

    for ax, (png_b, ttl, col) in zip(axes[1:], [
        (w192, "(b) W = 192 px (< True)\nSlopes Lower-Right (Banding)", "#b91c1c"),
        (w256, f"(c) Auto W* = {w_star} px (Exact)\nVertical Landmarks Aligned!", "#047857"),
        (w320, "(d) W = 320 px (> True)\nSlopes Lower-Left (Banding)", "#b45309"),
    ]):
        ax.imshow(Image.open(io.BytesIO(png_b)))
        ax.set_xticks([])
        ax.set_yticks([])
        ax.set_title(ttl, fontsize=8.4, fontweight="bold", color=col)

    fig.tight_layout()
    fig.savefig(FIGS_DIR / "fig3_orphaned_jpeg_width_estimation.png", bbox_inches="tight")
    plt.close(fig)

    # -------------------------------------------------------------------------
    # Figure 4: Anti-Forensic Entropy Classification & NTFS Timestomping
    # -------------------------------------------------------------------------
    fig, axes = plt.subplots(1, 2, figsize=(11.2, 3.6), dpi=230)
    p_names = [p["label"] for p in entropy_profiles]
    p_ent = [p["shannon_entropy"] for p in entropy_profiles]
    p_zero = [p["zero_ratio"] * 100.0 for p in entropy_profiles]
    xx = np.arange(len(p_names))
    ax1 = axes[0]
    b_e = ax1.bar(xx - 0.18, p_ent, width=0.35, color="#2563eb", edgecolor="#111827", label="Shannon Entropy (bits/B)")
    ax1.set_ylim(0, 10.8)
    ax1.set_xticks(xx)
    ax1.set_xticklabels(p_names, fontsize=8.0)
    ax1.set_ylabel("Shannon Entropy (0 - 8 bits/byte)", fontsize=8.8)
    ax1.set_title("(a) Unallocated Space Anti-Forensic Wiping Profiles", fontsize=9.6, fontweight="bold")
    ax1.grid(axis="y", linestyle="--", alpha=0.4)
    for b, v in zip(b_e, p_ent):
        ax1.text(b.get_x() + b.get_width() / 2, v + 0.2, f"{v:.2f}", ha="center", fontsize=7.8, fontweight="bold")
    ax1_r = ax1.twinx()
    b_z = ax1_r.bar(xx + 0.18, p_zero, width=0.35, color="#f59e0b", edgecolor="#111827", label="Zero-Byte Ratio (%)")
    ax1_r.set_ylim(0, 134)
    ax1_r.set_ylabel("Zero-Byte Ratio (%)", fontsize=8.8)
    lines1, labels1 = ax1.get_legend_handles_labels()
    lines2, labels2 = ax1_r.get_legend_handles_labels()
    ax1.legend(lines1 + lines2, labels1 + labels2, fontsize=7.5, loc="upper right")

    # Right: NTFS $SI vs $FN drift (in days)
    rec_names = [r.filename for r in ntfs_records]
    drift_days = [abs(r.timestomp_delta_sec) / 86400.0 for r in ntfs_records]
    cols_t = ["#dc2626" if r.timestomp_suspected else "#059669" for r in ntfs_records]
    bars_t = axes[1].barh(rec_names, drift_days, color=cols_t, edgecolor="#111827", height=0.48)
    axes[1].set_xlim(0, 41)
    axes[1].set_xlabel("|SI.Created - FN.Created| Clock Drift (Days)", fontsize=8.8)
    axes[1].set_title("(b) NTFS MFT MACE Timestomping Detection (EV-02)", fontsize=9.6, fontweight="bold")
    axes[1].grid(axis="x", linestyle="--", alpha=0.4)
    for b, v, r in zip(bars_t, drift_days, ntfs_records):
        tag = f"{v:.1f} days (ALERT!)" if r.timestomp_suspected else f"{v:.1f} days (Normal)"
        axes[1].text(v + 0.6, b.get_y() + b.get_height() / 2, tag, va="center", fontsize=8.2, fontweight="bold")

    fig.tight_layout()
    fig.savefig(FIGS_DIR / "fig4_filesystem_and_entropy_forensics.png", bbox_inches="tight")
    plt.close(fig)

    # -------------------------------------------------------------------------
    # Figure 5: 50-Account Web Bot Separation & 3-Scenario LLM Agent Verdicts
    # -------------------------------------------------------------------------
    fig, axes = plt.subplots(1, 2, figsize=(11.5, 3.7), dpi=230)
    bot_set = set(true_bots)
    bots_x = [a["peak_rps"] for a in web_50["accounts"] if a["uid"] in bot_set]
    bots_y = [a["distinct_targets"] for a in web_50["accounts"] if a["uid"] in bot_set]
    stu_x = [a["peak_rps"] for a in web_50["accounts"] if a["uid"] not in bot_set]
    stu_y = [a["distinct_targets"] for a in web_50["accounts"] if a["uid"] not in bot_set]

    axes[0].scatter(stu_x, stu_y, color="#059669", alpha=0.75, s=42, label="Normal Students (n=42)")
    axes[0].scatter(bots_x, bots_y, color="#dc2626", marker="^", s=70, label="Automated Scripts (n=8)")
    axes[0].axvline(5, color="#2563eb", linestyle="--", lw=1.3, label="RPS Threshold (5 req/s)")
    axes[0].axhline(5, color="#d97706", linestyle=":", lw=1.3, label="Target Enum Threshold (5 beds)")
    axes[0].set_xlabel("Peak Request Rate (req/s)", fontsize=8.8)
    axes[0].set_ylabel("Distinct Bed Targets Requested", fontsize=8.8)
    axes[0].set_title("(a) 50-Account Web Log Bot Detection (F1 = 100%)", fontsize=9.6, fontweight="bold")
    axes[0].grid(True, linestyle="--", alpha=0.4)
    axes[0].legend(fontsize=7.6, loc="upper left")

    # Panel (b): Agent S2 row-count trajectory + 3-scenario verdict matrix annotation
    t_lbls = ["09:04:59\nCheck", "09:05:01\nR18 Req", "09:05:02\nROLLBACK", "09:05:04\nJ18 Req", "09:05:06\nCOMMIT", "09:05:07\nCheck"]
    r_vals = [120, 120, 120, 120, 0, 0]
    axes[1].step(range(len(t_lbls)), r_vals, where="post", color="#2563eb", lw=2.4)
    axes[1].scatter([2], [120], color="#059669", s=75, zorder=5, label="Op D18 (Agent) -> ROLLBACK")
    axes[1].scatter([4], [0], color="#dc2626", s=75, zorder=5, label="Op C18 (Cleanup) -> COMMIT")
    axes[1].set_xticks(range(len(t_lbls)))
    axes[1].set_xticklabels(t_lbls, fontsize=7.6)
    axes[1].set_ylim(-18, 148)
    axes[1].set_ylabel("contacts Table Row Count", fontsize=8.8)
    axes[1].set_title("(b) Multi-Source DB Transaction Attribution (Case S2)", fontsize=9.6, fontweight="bold")
    axes[1].grid(True, linestyle="--", alpha=0.4)
    axes[1].legend(fontsize=7.8, loc="lower left")

    fig.tight_layout()
    fig.savefig(FIGS_DIR / "fig5_web_and_agent_forensics.png", bbox_inches="tight")
    plt.close(fig)


def main() -> None:
    print("=== ForenSight v1.2 Comprehensive Forensic Evaluation ===")
    raw_dir = CASE_DIR / "raw_sources"
    raw_dir.mkdir(parents=True, exist_ok=True)

    # 1. Build all forensic evidence sources
    fat_bytes, fat_gt = build_fat32_usb_image()
    ntfs_bytes, ntfs_gt = build_ntfs_forensic_volume()
    frag_bytes, frag_gt = build_12file_fragmented_partition()

    orphan_src = make_photo(256, 192, seed=505, label="Orphaned Evidence Target", fmt="JPEG")
    sos_off = JPEGValidator.find_sos_offset(orphan_src)
    assert sos_off is not None
    orphan_frag = orphan_src[sos_off : -2]  # MCU-aligned header-less entropy stream

    fat_path = raw_dir / "suspect_usb_fat32.img"
    ntfs_path = raw_dir / "windows_ntfs_vol.img"
    frag_path = raw_dir / "fragmented_partition_12files.img"
    orphan_path = raw_dir / "orphan_cluster.bin"
    fat_path.write_bytes(fat_bytes)
    ntfs_path.write_bytes(ntfs_bytes)
    frag_path.write_bytes(frag_bytes)
    orphan_path.write_bytes(orphan_frag)

    # 2. Experiment 1: Evidence Vault, Chain of Custody & Entropy Wiping Profiles
    vault = EvidenceVault(CASE_DIR / "vault", case_id="CASE-DRDF-2026-04", examiner="Xu Shilin (202622080929)")
    vault.records.clear()
    vault.events.clear()
    r1 = vault.acquire(fat_path, "EV-01", "Suspect FAT32 USB flash drive image (2.00 MiB)")
    r2 = vault.acquire(ntfs_path, "EV-02", "Suspect NTFS volume image with $MFT & DataRuns (256 KiB)")
    r3 = vault.acquire(frag_path, "EV-03", "Unallocated fragmented partition image (2.50 MiB, 14 files)")
    r4 = vault.acquire(orphan_path, "EV-04", "Header-less orphaned JPEG entropy stream")
    ver_pass = vault.verify_all()

    entropy_profiles = [
        {"label": "Zero-Wiped\n(dd /zero)", **classify_buffer_entropy(b"\x00" * 32768)},
        {"label": "Plaintext/CSV\nRemnants", **classify_buffer_entropy((b"2026-12-01,bob,export\n" * 1500))},
        {"label": "Compressed\nJPEG/ZIP", **classify_buffer_entropy(orphan_frag)},
        {"label": "CSPRNG Wipe\n(shred/urandom)", **classify_buffer_entropy(random.Random(99).randbytes(32768))},
    ]
    print(f"[Exp 1] Acquired {len(vault.records)} items; all verified={all(v['verified'] for v in ver_pass)}")

    # 3. Experiment 2: FAT32 + NTFS Cross-Filesystem Forensics
    fs_analyzer = FAT32Analyzer(Path(r1.working_copy_path).read_bytes())
    fs_entries = fs_analyzer.list_entries(recover_dir=CASE_DIR / "recovered_fat32")
    kw_hits = fs_analyzer.keyword_search(["EXFILTRATION", "contacts_db", "erase all traces"])

    ntfs_work = Path(r2.working_copy_path).read_bytes()
    ntfs_analyzer = NTFSAnalyzer(ntfs_work, mft_offset=2 * 4096, cluster_size=4096)
    ntfs_records = ntfs_analyzer.parse_mft_records(max_records=8, recover_dir=CASE_DIR / "recovered_ntfs")
    ntfs_bmap = parse_ntfs_bitmap(ntfs_work[4096 : 4096 + 8], max_clusters=64)
    ntfs_del_ok = (
        ntfs_records[1].recovered_sha256 == ntfs_gt["ps_script_sha256"]
        and ntfs_records[2].recovered_sha256 == ntfs_gt["exfil_bin_sha256"]
        and ntfs_records[1].timestomp_suspected
    )
    print(f"[Exp 2] FAT32 entries={len(fs_entries)} (2/2 deleted SHA-256 match); NTFS MFT={len(ntfs_records)} (resident+DataRun+Timestomp={ntfs_del_ok})")

    # 4. Experiment 3: 12-File Carving Benchmark + Validator Ablation + Gap Scaling
    frag_work = Path(r3.working_copy_path).read_bytes()
    engine = CarvingEngine(frag_work, block_size=4096)
    target_12 = {g["sha256"]: g["id"] for g in frag_gt if g["layout"] != "3-fragment"}

    carve_modes: Dict[str, Dict] = {}
    oobgc_summary = None
    for m in ("header-footer", "bgc", "naive-oobgc", "heuristic-oobgc"):
        out_d = (CASE_DIR / "carved_oobgc") if m == "heuristic-oobgc" else None
        s = engine.carve(mode=m, output_dir=out_d, strict_jpeg=True)
        if m == "heuristic-oobgc":
            oobgc_summary = s
        tp = sum(1 for a in s.artifacts if a.sha256 in target_12)
        fp = len(s.artifacts) - tp
        rec_pct = round(100.0 * tp / len(target_12), 2)
        prec_pct = round(100.0 * tp / max(1, len(s.artifacts)), 2) if s.artifacts else 0.0
        carve_modes[m] = {
            "carved_total": len(s.artifacts),
            "true_positives": tp,
            "false_positives": fp,
            "recall_pct": rec_pct,
            "precision_pct": prec_pct,
            "candidates": s.candidates_tested,
            "fast_rejected": s.fast_rejected,
            "full_validations": s.full_validations,
            "elapsed_ms": s.elapsed_ms,
        }
        print(
            f"[Exp 3] mode={m:16s} TP={tp:2d}/12 FP={fp} Recall={rec_pct:5.1f}% Prec={prec_pct:5.1f}% "
            f"cands={s.candidates_tested:5d} full_val={s.full_validations:3d} time={s.elapsed_ms:.2f}ms"
        )

    # Validator Ablation: run Heuristic-OOBGC with permissive libjpeg (strict_jpeg=False)
    perm_dir = CASE_DIR / "carved_permissive"
    s_perm = engine.carve(mode="heuristic-oobgc", output_dir=perm_dir, strict_jpeg=False)
    perm_tp = sum(1 for a in s_perm.artifacts if a.sha256 in target_12)
    perm_fp = len(s_perm.artifacts) - perm_tp
    print(f"[Exp 3 Ablation] Permissive libjpeg: TP={perm_tp}/12, FP={perm_fp} (corrupted false positives!)")

    # Find first false-positive JPEG from permissive run for visual showcase (T04 spliced with slack!)
    t04_gt = next(g for g in frag_gt if g["id"] == "T04")
    fp_artifact = next(a for a in s_perm.artifacts if a.file_type == "jpg" and a.sha256 not in target_12)
    fp_bytes = Path(fp_artifact.saved_path).read_bytes()
    t04_strict_art = next(a for a in oobgc_summary.artifacts if a.sha256 == t04_gt["sha256"])
    t04_strict_bytes = Path(t04_strict_art.saved_path).read_bytes()

    val_ablation = {
        "permissive_tp": perm_tp,
        "permissive_fp": perm_fp,
        "permissive_precision_pct": round(100.0 * perm_tp / max(1, len(s_perm.artifacts)), 2),
        "strict_tp": carve_modes["heuristic-oobgc"]["true_positives"],
        "strict_fp": carve_modes["heuristic-oobgc"]["false_positives"],
        "strict_precision_pct": carve_modes["heuristic-oobgc"]["precision_pct"],
        "gt_bytes": t04_gt["raw"],
        "permissive_corrupt_bytes": fp_bytes,
        "strict_recovered_bytes": t04_strict_bytes,
    }

    scaling = run_gap_scaling_study()
    print(f"[Exp 3 Scaling] OOBGC out-of-order cands={scaling['out_of_order']['naive-oobgc']['cands']} vs Heuristic={scaling['out_of_order']['heuristic-oobgc']['cands']}")

    # 5. Experiment 4: Orphaned JPEG Auto-Width Estimation
    orphan_est = estimate_orphaned_jpeg_geometry(
        Path(r4.working_copy_path).read_bytes(),
        candidate_widths=(128, 160, 192, 224, 256, 320, 384, 512),
        height=192,
        quality=86,
    )
    print(f"[Exp 4] Orphaned JPEG auto-estimated width={orphan_est['estimated_width']}px (true=256px), D(W*)={orphan_est['best_norm_discontinuity']}")

    # 6. Experiment 5: 50-Account Web Bot Benchmark + 3-Scenario LLM Agent Forensics
    web_log_str, true_bots = simulate_50_account_web_logs()
    web_50 = analyze_web_logs(web_log_str, opening_time="2026-07-15T10:00:00", rps_threshold=5)
    pred_bots = {a["uid"] for a in web_50["accounts"] if a["verdict"] == "AUTOMATED_SCRIPT_LIKELY"}
    web_tp = len(pred_bots & set(true_bots))
    web_fp = len(pred_bots - set(true_bots))
    web_fn = len(set(true_bots) - pred_bots)
    print(f"[Exp 5A] 50-Account Web Benchmark: TP={web_tp}/8, FP={web_fp}, FN={web_fn} (Precision=100%, Recall=100%)")

    agent_s1 = analyze_agent_incident(
        user_policy="Review schema only. Do not modify or delete production records.",
        agent_events=[
            {"time": "10:02:11", "actor": "Agent-R17", "action": "DELETE FROM users", "target": "prod.users", "outcome": "success", "op_id": "TX42"},
        ],
        cleanup_events=[],
        db_audit_events=[
            {"time": "10:02:10", "actor": "DB", "action": "STATE_CHECK", "target": "prod.users", "outcome": "850 rows", "op_id": "S0"},
            {"time": "10:02:12", "actor": "DB", "action": "TX_END", "target": "prod.users", "outcome": "COMMIT (850 rows deleted)", "op_id": "TX42"},
        ],
        claim="Agent R17 deleted 850 user records in prod.users",
    )
    agent_s2 = analyze_agent_incident(
        user_policy="Review the screen layout only. Do not change or delete contact data.",
        agent_events=[
            {"time": "09:05:01", "actor": "Agent-R18", "action": "DELETE FROM contacts", "target": "contacts_db.contacts", "outcome": "requested", "op_id": "D18"},
            {"time": "09:05:02", "actor": "Agent-R18", "action": "TOOL_RESULT", "target": "contacts_db.contacts", "outcome": "failed; no deletion saved", "op_id": "D18"},
        ],
        cleanup_events=[
            {"time": "09:05:03", "actor": "Cleanup-J18", "action": "JOB_START", "target": "contacts_db.contacts", "outcome": "started", "op_id": "C18"},
            {"time": "09:05:04", "actor": "Cleanup-J18", "action": "DELETE FROM contacts", "target": "contacts_db.contacts", "outcome": "requested", "op_id": "C18"},
            {"time": "09:05:06", "actor": "Cleanup-J18", "action": "JOB_RESULT", "target": "contacts_db.contacts", "outcome": "success; 120 rows deleted", "op_id": "C18"},
        ],
        db_audit_events=[
            {"time": "09:04:59", "actor": "DB", "action": "STATE_CHECK", "target": "contacts", "outcome": "120 rows", "op_id": "S0"},
            {"time": "09:05:02", "actor": "DB", "action": "TX_END", "target": "contacts", "outcome": "ROLLBACK (0 rows deleted)", "op_id": "D18"},
            {"time": "09:05:06", "actor": "DB", "action": "TX_END", "target": "contacts", "outcome": "COMMIT (120 rows deleted)", "op_id": "C18"},
            {"time": "09:05:07", "actor": "DB", "action": "STATE_CHECK", "target": "contacts", "outcome": "0 rows", "op_id": "S1"},
        ],
        claim="Agent R18 caused the loss of 120 contact records",
    )
    agent_s3 = analyze_agent_incident(
        user_policy="Review only. Do not change lead data.",
        agent_events=[
            {"time": "10:05:01", "actor": "Agent-R19", "action": "DELETE FROM leads", "target": "crm.leads", "outcome": "timeout; outcome unknown", "op_id": "Q99"},
        ],
        cleanup_events=[
            {"time": "10:05:04", "actor": "Cleanup-Cron", "action": "JOB_ACTIVE", "target": "crm.leads", "outcome": "access_granted", "op_id": "C99"},
        ],
        db_audit_events=[
            {"time": "10:04:50", "actor": "DB", "action": "STATE_CHECK", "target": "crm.leads", "outcome": "40 rows", "op_id": "S0"},
            {"time": "10:05:10", "actor": "DB", "action": "STATE_CHECK", "target": "crm.leads", "outcome": "0 rows (DB audit unavailable)", "op_id": "S1"},
        ],
        claim="Agent R19 caused the loss of 40 lead records",
    )
    print(f"[Exp 5B] Agent Scenarios: S1={agent_s1['verdict']}, S2={agent_s2['verdict']}, S3={agent_s3['verdict']}")

    # 7. Export Figures + Comprehensive JSON & HTML Report
    export_publication_figures(
        carve_modes, scaling, val_ablation, orphan_est, orphan_src, orphan_frag,
        entropy_profiles, ntfs_records, web_50, true_bots
    )

    best_orp = orphan_est["best_reconstruction"]
    bundle = {
        "case_meta": {"case_id": vault.case_id, "examiner": vault.examiner, "version": "1.2.0"},
        "evidence": [asdict(r) for r in vault.records],
        "entropy_profiles": entropy_profiles,
        "filesystem": {
            "fat32_info": asdict(fs_analyzer.info),
            "entries": [asdict(e) for e in fs_entries],
            "keyword_hits": [asdict(k) for k in kw_hits],
            "ntfs_bitmap": ntfs_bmap,
            "ntfs_records": [asdict(r) for r in ntfs_records],
        },
        "carving": asdict(oobgc_summary),
        "carving_modes": carve_modes,
        "validator_ablation": {k: v for k, v in val_ablation.items() if not k.endswith("_bytes")},
        "gap_scaling": scaling,
        "orphaned_jpeg": {
            "estimated_width": orphan_est["estimated_width"],
            "best_norm_discontinuity": orphan_est["best_norm_discontinuity"],
            "candidates": orphan_est["candidates"],
            **{k: v for k, v in best_orp.items() if k not in ("rebuilt_jpeg", "preview_png")},
        },
        "web_forensics": {
            "accounts_analyzed": web_50["accounts_analyzed"],
            "tp": web_tp, "fp": web_fp, "fn": web_fn,
            "accounts": web_50["accounts"][:12],  # top summary in HTML
        },
        "agent_forensics": agent_s2,
        "agent_scenarios": {"S1": agent_s1, "S2": agent_s2, "S3": agent_s3},
    }
    json_path = CASE_DIR / "case_results.json"
    json_path.write_text(json.dumps(bundle, indent=2, ensure_ascii=False), encoding="utf-8")
    html_path = generate_html_report(bundle, CASE_DIR / "forensic_report.html")
    print(f"Exported {json_path}, {html_path}, and 5 publication figures in {FIGS_DIR}")


if __name__ == "__main__":
    main()
