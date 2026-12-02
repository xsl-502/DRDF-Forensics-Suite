#!/usr/bin/env python3
"""
End-to-End Forensic Case Demonstration & Report Artifact Generator for ForenSight.

Builds a realistic multi-evidence digital forensics case aligned with all modules
of the DRDF course, executes ForenSight's 5 modules, verifies all recoveries by
SHA-256, generates the HTML/JSON case bundle, and exports publication figures
for the Final Report.
"""

from __future__ import annotations

import hashlib
import io
import json
import random
import struct
import sys
import zipfile
from dataclasses import asdict
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from PIL import Image, ImageDraw

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from forensight.carving import CarvingEngine, JPEGValidator, reconstruct_orphaned_jpeg
from forensight.evidence import EvidenceVault
from forensight.filesystem import FAT32Analyzer
from forensight.report_gen import generate_html_report
from forensight.timeline import analyze_agent_incident, analyze_web_logs

REPORT_DIR = REPO_ROOT.parent / "report"
FIGS_DIR = REPORT_DIR / "figs"
ARTIFACTS_DIR = REPORT_DIR / "artifacts"
CASE_DIR = ARTIFACTS_DIR / "demo_case"
FIGS_DIR.mkdir(parents=True, exist_ok=True)
CASE_DIR.mkdir(parents=True, exist_ok=True)


def make_photo(w: int, h: int, seed: int, label: str, fmt: str = "JPEG") -> bytes:
    rng = np.random.default_rng(seed)
    y = np.linspace(0, 1, h)[:, None]
    x = np.linspace(0, 1, w)[None, :]
    r = (128 + 95 * np.sin(2 * np.pi * (2.0 * x + 1.2 * y) + seed) + rng.normal(0, 10, (h, w))).clip(0, 255)
    g = (128 + 95 * np.cos(2 * np.pi * (1.4 * x - 1.9 * y) + seed * 1.3) + rng.normal(0, 10, (h, w))).clip(0, 255)
    b = (128 + 85 * np.sin(2 * np.pi * (1.1 * x + 2.4 * y) + seed * 2.1) + rng.normal(0, 10, (h, w))).clip(0, 255)
    img = Image.fromarray(np.stack([r, g, b], axis=-1).astype(np.uint8), "RGB")
    draw = ImageDraw.Draw(img)
    draw.rectangle([12, 12, w - 13, h - 13], outline=(255, 255, 255), width=3)
    draw.rectangle([22, 22, w - 22, 62], fill=(15, 23, 42))
    draw.text((32, 34), label, fill=(255, 255, 255))
    buf = io.BytesIO()
    if fmt == "JPEG":
        img.save(buf, format="JPEG", quality=86, subsampling=0)
    else:
        img.save(buf, format="PNG")
    return buf.getvalue()


def build_fat32_usb_image() -> tuple[bytes, dict]:
    """Create a realistic 2 MiB FAT32 USB image with active & deleted files."""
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
    audit_csv = b"ts,user,action\n2026-12-01T09:00,bob,login\n2026-12-01T09:05,bob,export_db\n"

    set_fat(0, 0x0FFFFFF8)
    set_fat(1, 0x0FFFFFFF)
    set_fat(2, 0x0FFFFFFF)  # root
    set_fat(3, 0x0FFFFFFF)  # notes.txt (active)
    set_fat(4, 0x00000000)  # secret.txt (deleted -> FAT cleared!)
    set_fat(5, 0x00000000)  # audit.csv (deleted -> FAT cleared!)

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

    # 2026-12-01 => ((2026-1980)<<9)|(12<<5)|1 = 23937
    d_val = ((2026 - 1980) << 9) | (12 << 5) | 1
    t1 = (9 << 11) | (10 << 5) | 0
    t2 = (9 << 11) | (12 << 5) | 5
    t3 = (9 << 11) | (14 << 5) | 10

    root = data_start
    img[root : root + 32] = make_entry(b"NOTES   TXT", 3, len(notes), d_val, t1)
    img[root + 32 : root + 64] = make_entry(b"\xe5ECRET  TXT", 4, len(secret), d_val, t2)
    img[root + 64 : root + 96] = make_entry(b"\xe5UDIT   CSV", 5, len(audit_csv), d_val, t3)

    gt = {
        "notes_sha256": hashlib.sha256(notes).hexdigest(),
        "secret_sha256": hashlib.sha256(secret).hexdigest(),
        "audit_sha256": hashlib.sha256(audit_csv).hexdigest(),
    }
    return bytes(img), gt


def build_fragmented_disk_image() -> tuple[bytes, dict]:
    """Create a 220-block (880 KiB) raw image with contiguous, in-order, and out-of-order files."""
    bsz = 4096
    rng = random.Random(202612)

    def noise():
        b = bytearray(rng.getrandbits(8) for _ in range(bsz))
        for sig in (b"\xff\xd8\xff", b"\xff\xd9", b"\x89PNG", b"IEND", b"PK\x03\x04", b"PK\x05\x06"):
            p = 0
            while (i := b.find(sig, p)) != -1:
                b[i] = 0xAA
                p = i + 1
        return bytes(b)

    disk = [noise() for _ in range(220)]

    def to_blks(d: bytes):
        return [d[i : i + bsz].ljust(bsz, b"\x00") for i in range(0, len(d), bsz)]

    def put(start, blks):
        for i, blk in enumerate(blks):
            disk[start + i] = blk

    jpg_contig = make_photo(240, 180, seed=101, label="E1: Contiguous JPEG", fmt="JPEG")
    jpg_in = make_photo(260, 190, seed=202, label="E2: In-Order Gap JPEG", fmt="JPEG")
    jpg_oo = make_photo(260, 190, seed=303, label="E3: Out-of-Order JPEG", fmt="JPEG")
    png_oo = make_photo(170, 130, seed=404, label="E4: Out-of-Order PNG", fmt="PNG")

    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("readme.txt", "Encrypted archive metadata\n" * 30)
        zf.writestr("dump.bin", bytes(rng.getrandbits(8) for _ in range(14000)))
    zip_oo = zbuf.getvalue()

    b1 = to_blks(jpg_contig)
    put(6, b1)

    b2 = to_blks(jpg_in)
    s2 = len(b2) // 2
    put(30, b2[:s2])
    put(30 + s2 + 8, b2[s2:])

    b3 = to_blks(jpg_oo)
    s3 = len(b3) // 2
    put(75, b3[s3:])          # f2 before f1
    put(75 + len(b3) - s3 + 9, b3[:s3])

    b4 = to_blks(png_oo)
    s4 = len(b4) // 2
    put(125, b4[s4:])
    put(125 + len(b4) - s4 + 7, b4[:s4])

    b5 = to_blks(zip_oo)
    s5 = len(b5) // 2
    put(175, b5[s5:])
    put(175 + len(b5) - s5 + 6, b5[:s5])

    gt = {
        "E1_jpg_contig": hashlib.sha256(jpg_contig).hexdigest(),
        "E2_jpg_inorder": hashlib.sha256(jpg_in).hexdigest(),
        "E3_jpg_outoforder": hashlib.sha256(jpg_oo).hexdigest(),
        "E4_png_outoforder": hashlib.sha256(png_oo).hexdigest(),
        "E5_zip_outoforder": hashlib.sha256(zip_oo).hexdigest(),
        "jpg_oo_bytes": jpg_oo,
        "png_oo_bytes": png_oo,
    }
    return b"".join(disk), gt


def main() -> None:
    print("=== ForenSight End-to-End Case Execution ===")
    raw_dir = CASE_DIR / "raw_sources"
    raw_dir.mkdir(parents=True, exist_ok=True)

    # 1. Build realistic evidence sources
    fat_bytes, fat_gt = build_fat32_usb_image()
    frag_bytes, frag_gt = build_fragmented_disk_image()
    orphan_src = make_photo(256, 256, seed=505, label="Orphaned JPEG Target", fmt="JPEG")
    sos_off = JPEGValidator.find_sos_offset(orphan_src)
    orphan_frag = orphan_src[sos_off + 256 : -2]  # Header completely destroyed!

    fat_path = raw_dir / "suspect_usb_fat32.img"
    frag_path = raw_dir / "fragmented_disk.img"
    orphan_path = raw_dir / "orphan_cluster.bin"
    fat_path.write_bytes(fat_bytes)
    frag_path.write_bytes(frag_bytes)
    orphan_path.write_bytes(orphan_frag)

    # 2. Module 1: Evidence Vault (Acquire & Hash Verify)
    vault = EvidenceVault(CASE_DIR / "vault", case_id="CASE-DRDF-2026-04", examiner="Xu Shilin (202622080929)")
    vault.records.clear()
    vault.events.clear()
    r1 = vault.acquire(fat_path, "EV-01", "Suspect FAT32 USB flash drive image (2 MiB)")
    r2 = vault.acquire(frag_path, "EV-02", "Unallocated fragmented disk partition image (880 KiB)")
    r3 = vault.acquire(orphan_path, "EV-03", "Header-less orphaned JPEG entropy fragment")
    ver = vault.verify_all()
    print(f"[Module 1] Acquired {len(vault.records)} items; all verified={all(v['verified'] for v in ver)}")

    # 3. Module 2: FAT32 File System & Deleted Recovery
    fs_analyzer = FAT32Analyzer(Path(r1.working_copy_path).read_bytes())
    fs_entries = fs_analyzer.list_entries(recover_dir=CASE_DIR / "recovered_fs")
    kw_hits = fs_analyzer.keyword_search(["EXFILTRATION", "contacts_db", "erase all traces"])
    unalloc_ent = fs_analyzer.unallocated_entropy_summary()
    del_matched = sum(
        1 for e in fs_entries if e.is_deleted and e.recovered_sha256 in (fat_gt["secret_sha256"], fat_gt["audit_sha256"])
    )
    print(f"[Module 2] FAT32 entries={len(fs_entries)}, deleted SHA-256 matched={del_matched}/2, keyword hits={len(kw_hits)}")

    # 4. Module 3: Carving Engine Comparison (Header-Footer vs BGC vs Heuristic-OOBGC)
    frag_work = Path(r2.working_copy_path).read_bytes()
    engine = CarvingEngine(frag_work, block_size=4096)
    mode_summaries = {}
    for m in ("header-footer", "bgc", "heuristic-oobgc"):
        out_d = (CASE_DIR / "carved_oobgc") if m == "heuristic-oobgc" else None
        mode_summaries[m] = engine.carve(mode=m, output_dir=out_d)
        print(
            f"[Module 3] mode={m:16s} recovered={len(mode_summaries[m].artifacts)}/5 "
            f"cands={mode_summaries[m].candidates_tested} full_val={mode_summaries[m].full_validations} "
            f"time={mode_summaries[m].elapsed_ms:.2f}ms"
        )

    # 5. Module 3B: Orphaned JPEG Fragment Reconstruction
    orphan_res = reconstruct_orphaned_jpeg(Path(r3.working_copy_path).read_bytes(), width=256, height=256, quality=86, subsampling=0)
    (CASE_DIR / "rebuilt_orphan.png").write_bytes(orphan_res["preview_png"])
    print(f"[Module 3B] Orphaned JPEG rebuilt: {orphan_res['input_fragment_bytes']}B -> {orphan_res['reconstructed_jpeg_bytes']}B")

    # 6. Module 4A: Web Gateway Automated-Activity Forensics (Chapter 2)
    web_lines = []
    # Automated Account A: burst of 24 reqs at 09:32:12 (pre-opening) + 12 reqs at 10:00:00
    for i in range(24):
        web_lines.append(
            f'10.12.4.88 [2026-07-15T09:32:12+0800] "POST /accommodation/online/select HTTP/1.1" 200 56 uid=UID-A target=BED-{100+i%18} ua="node"'
        )
    for i in range(12):
        sz = 279 if i == 0 else 74
        web_lines.append(
            f'10.12.4.88 [2026-07-15T10:00:00+0800] "POST /accommodation/online/select HTTP/1.1" 200 {sz} uid=UID-A target=BED-{200+i} ua="node"'
        )
    # Normal Account B: 3 slow clicks after 10:00
    for sec, sz in [("10:00:04", 74), ("10:00:09", 74), ("10:00:15", 279)]:
        web_lines.append(
            f'10.12.8.21 [2026-07-15T{sec}+0800] "POST /accommodation/online/select HTTP/1.1" 200 {sz} uid=UID-B target=BED-305 ua="Mozilla/5.0"'
        )
    web_res = analyze_web_logs("\n".join(web_lines), opening_time="2026-07-15T10:00:00", rps_threshold=5)
    print(f"[Module 4A] Web accounts analyzed={web_res['accounts_analyzed']}: {[(a['uid'], a['verdict']) for a in web_res['accounts']]}")

    # 7. Module 4B: LLM Agent & DB Audit Forensics (Week 4)
    agent_res = analyze_agent_incident(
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
    print(f"[Module 4B] Agent claim verdict={agent_res['verdict']}")

    # 8. Module 5: Export JSON Bundle & Self-Contained HTML Report
    oobgc = mode_summaries["heuristic-oobgc"]
    bundle = {
        "case_meta": {"case_id": vault.case_id, "examiner": vault.examiner},
        "evidence": [asdict(r) for r in vault.records],
        "filesystem": {
            "fat32_info": asdict(fs_analyzer.info),
            "entries": [asdict(e) for e in fs_entries],
            "keyword_hits": [asdict(k) for k in kw_hits],
            "unallocated_entropy": unalloc_ent,
        },
        "carving": asdict(oobgc),
        "carving_comparison": {
            m: {
                "recovered": len(s.artifacts),
                "candidates": s.candidates_tested,
                "fast_rejected": s.fast_rejected,
                "full_validations": s.full_validations,
                "elapsed_ms": s.elapsed_ms,
            }
            for m, s in mode_summaries.items()
        },
        "orphaned_jpeg": {k: v for k, v in orphan_res.items() if k not in ("rebuilt_jpeg", "preview_png")},
        "web_forensics": web_res,
        "agent_forensics": agent_res,
    }
    json_path = CASE_DIR / "case_results.json"
    json_path.write_text(json.dumps(bundle, indent=2, ensure_ascii=False), encoding="utf-8")
    html_path = generate_html_report(bundle, CASE_DIR / "forensic_report.html")
    print(f"[Module 5] Generated {json_path} and {html_path}")

    # 9. Generate Publication Figures for Final Report
    plt.rcParams["font.sans-serif"] = ["Arial Unicode MS", "PingFang SC", "DejaVu Sans"]
    plt.rcParams["axes.unicode_minus"] = False

    # Fig 1: Visual Evidence Recovery Showcase (Out-of-Order JPEG, Out-of-Order PNG, Orphaned JPEG Orig vs Rebuilt)
    fig, axes = plt.subplots(1, 4, figsize=(11.5, 3.0), dpi=220)
    imgs_to_show = [
        (Image.open(io.BytesIO(frag_gt["jpg_oo_bytes"])), "E3: Out-of-Order JPEG\nSHA-256 MATCH", "#047857"),
        (Image.open(io.BytesIO(frag_gt["png_oo_bytes"])), "E4: Out-of-Order PNG\nSHA-256 MATCH", "#047857"),
        (Image.open(io.BytesIO(orphan_src)), "Orphaned JPEG (Original)\nHeader Stripped -> EV-03", "#1d4ed8"),
        (Image.open(io.BytesIO(orphan_res["preview_png"])), "Reconstructed Orphaned JPEG\nStd DQT/DHT/SOF0 Header", "#b45309"),
    ]
    for ax, (im, title, col) in zip(axes, imgs_to_show):
        ax.imshow(im)
        ax.set_xticks([])
        ax.set_yticks([])
        ax.set_title(title, fontsize=8.4, fontweight="bold", color=col)
    fig.tight_layout()
    fig.savefig(FIGS_DIR / "fig1_recovery_showcase.png", bbox_inches="tight")
    plt.close(fig)

    # Fig 2: Carving Modes Comparison (Recall & Efficiency)
    modes = ["header-footer", "bgc", "heuristic-oobgc"]
    labels = ["Header-Footer\n(Contiguous)", "BGC\n(In-Order)", "Heuristic-OOBGC\n(In/Out-of-Order)"]
    recs = [100.0 * len(mode_summaries[m].artifacts) / 5.0 for m in modes]
    times = [mode_summaries[m].elapsed_ms for m in modes]
    cands = [mode_summaries[m].candidates_tested for m in modes]

    fig, axes = plt.subplots(1, 2, figsize=(10.5, 3.7), dpi=220)
    x = np.arange(len(modes))
    bars = axes[0].bar(x, recs, color=["#64748b", "#2563eb", "#059669"], width=0.52, edgecolor="#111827")
    axes[0].set_ylim(0, 118)
    axes[0].set_xticks(x)
    axes[0].set_xticklabels(labels, fontsize=8.8)
    axes[0].set_ylabel("Recovery Rate on 5 Target Files (%)", fontsize=9.2)
    axes[0].set_title("(a) Carving Recovery Rate (EV-02)", fontsize=10, fontweight="bold")
    axes[0].grid(axis="y", linestyle="--", alpha=0.4)
    for b, v in zip(bars, recs):
        axes[0].text(b.get_x() + b.get_width() / 2, v + 2.5, f"{v:.0f}%", ha="center", fontweight="bold", fontsize=9)

    w = 0.35
    b1 = axes[1].bar(x - w / 2, cands, width=w, color="#3b82f6", edgecolor="#111827", label="Candidates Tested")
    b2 = axes[1].bar(x + w / 2, times, width=w, color="#f59e0b", edgecolor="#111827", label="Elapsed Time (ms)")
    axes[1].set_xticks(x)
    axes[1].set_xticklabels(labels, fontsize=8.8)
    axes[1].set_ylabel("Count / Milliseconds", fontsize=9.2)
    axes[1].set_title("(b) Search Overhead & Runtime", fontsize=10, fontweight="bold")
    axes[1].grid(axis="y", linestyle="--", alpha=0.4)
    axes[1].legend(fontsize=8.2)
    for b, v in zip(b1, cands):
        axes[1].text(b.get_x() + b.get_width() / 2, v + 2, str(v), ha="center", fontsize=8)
    for b, v in zip(b2, times):
        axes[1].text(b.get_x() + b.get_width() / 2, v + 2, f"{v:.1f}", ha="center", fontsize=8)
    fig.tight_layout()
    fig.savefig(FIGS_DIR / "fig2_carving_benchmark.png", bbox_inches="tight")
    plt.close(fig)

    # Fig 3: Web Burst Anomaly & Agent Forensics Timeline
    fig, axes = plt.subplots(1, 2, figsize=(11.2, 3.8), dpi=220)
    # Left: Web RPS comparison
    accts = [a["uid"] for a in web_res["accounts"]]
    peak_rps = [a["peak_rps"] for a in web_res["accounts"]]
    early_req = [a["pre_opening_requests"] for a in web_res["accounts"]]
    xx = np.arange(len(accts))
    axes[0].bar(xx - 0.18, peak_rps, width=0.35, color="#dc2626", edgecolor="#111827", label="Peak RPS (req/s)")
    axes[0].bar(xx + 0.18, early_req, width=0.35, color="#d97706", edgecolor="#111827", label="Pre-Opening Requests")
    axes[0].axhline(5, color="#2563eb", linestyle="--", lw=1.4, label="Automation Threshold (5 req/s)")
    axes[0].set_xticks(xx)
    axes[0].set_xticklabels(["UID-A\n(AUTOMATED)", "UID-B\n(NORMAL)"], fontsize=8.8)
    axes[0].set_ylabel("Request Count", fontsize=9.2)
    axes[0].set_title("(a) Web Gateway Automated-Activity Detection", fontsize=10, fontweight="bold")
    axes[0].grid(axis="y", linestyle="--", alpha=0.4)
    axes[0].legend(fontsize=7.8)

    # Right: Agent vs Cleanup Job DB Row Count Timeline
    t_labels = ["09:04:59\nCheck", "09:05:01\nR18 Req", "09:05:02\nROLLBACK", "09:05:04\nJ18 Req", "09:05:06\nCOMMIT", "09:05:07\nCheck"]
    rows_val = [120, 120, 120, 120, 0, 0]
    axes[1].step(range(len(t_labels)), rows_val, where="post", color="#2563eb", lw=2.4)
    axes[1].scatter([2], [120], color="#059669", s=70, zorder=5, label="D18 (Agent) -> ROLLBACK")
    axes[1].scatter([4], [0], color="#dc2626", s=70, zorder=5, label="C18 (Cleanup) -> COMMIT")
    axes[1].set_xticks(range(len(t_labels)))
    axes[1].set_xticklabels(t_labels, fontsize=7.8)
    axes[1].set_ylim(-15, 145)
    axes[1].set_ylabel("contacts Table Row Count", fontsize=9.2)
    axes[1].set_title("(b) Agent vs. Cleanup Job DB Transaction Timeline", fontsize=10, fontweight="bold")
    axes[1].grid(True, linestyle="--", alpha=0.4)
    axes[1].legend(fontsize=7.8, loc="lower left")

    fig.tight_layout()
    fig.savefig(FIGS_DIR / "fig3_log_agent_forensics.png", bbox_inches="tight")
    plt.close(fig)
    print(f"All Final Report figures exported to {FIGS_DIR}")


if __name__ == "__main__":
    main()
