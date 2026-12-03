"""
Command-Line Interface (CLI) for ForenSight Digital Forensics Suite.
"""

from __future__ import annotations

import argparse
import json
from dataclasses import asdict
from pathlib import Path

from . import __version__
from .carving import (
    CarvingEngine,
    estimate_orphaned_jpeg_geometry,
    reconstruct_orphaned_jpeg,
)
from .evidence import EvidenceVault
from .filesystem import FAT32Analyzer, NTFSAnalyzer, parse_partitions
from .timeline import analyze_web_logs
from .web_ui import serve_dashboard


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="forensight",
        description=f"ForenSight v{__version__} — Integrated Digital Forensics & Data Recovery Suite",
    )
    sub = p.add_subparsers(dest="cmd", required=True)

    # 1. acquire
    p_acq = sub.add_parser("acquire", help="Register evidence, create read-only copy, and log SHA-256")
    p_acq.add_argument("--case-dir", required=True, type=Path)
    p_acq.add_argument("--source", required=True, type=Path)
    p_acq.add_argument("--id", required=True, dest="ev_id")
    p_acq.add_argument("--desc", default="")

    # 2. verify
    p_ver = sub.add_parser("verify", help="Verify SHA-256 integrity of all registered evidence")
    p_ver.add_argument("--case-dir", required=True, type=Path)

    # 3. fs-analyze
    p_fs = sub.add_parser("fs-analyze", help="Parse MBR/GPT & FAT32, recover deleted files, search keywords")
    p_fs.add_argument("--image", required=True, type=Path)
    p_fs.add_argument("--recover-dir", type=Path, default=None)
    p_fs.add_argument("--keywords", nargs="*", default=[])

    # 4. ntfs-analyze
    p_ntfs = sub.add_parser("ntfs-analyze", help="Parse NTFS $MFT records, decode DataRuns, and detect timestomping")
    p_ntfs.add_argument("--image", required=True, type=Path)
    p_ntfs.add_argument("--mft-offset", required=True, type=int)
    p_ntfs.add_argument("--cluster-size", default=4096, type=int)
    p_ntfs.add_argument("--recover-dir", type=Path, default=None)

    # 5. carve
    p_carve = sub.add_parser("carve", help="Carve contiguous, in-order, and out-of-order fragmented files")
    p_carve.add_argument("--image", required=True, type=Path)
    p_carve.add_argument(
        "--mode",
        choices=["header-footer", "bgc", "naive-oobgc", "heuristic-oobgc"],
        default="heuristic-oobgc",
    )
    p_carve.add_argument("--block-size", type=int, default=4096)
    p_carve.add_argument("--out-dir", type=Path, default=None)

    # 6. orphan-jpg
    p_orp = sub.add_parser("orphan-jpg", help="Reconstruct viewable JPEG from header-less orphaned fragment")
    p_orp.add_argument("--fragment", required=True, type=Path)
    p_orp.add_argument("--width", type=int, default=256)
    p_orp.add_argument("--height", type=int, default=256)
    p_orp.add_argument("--auto-width", action="store_true", help="Automatically estimate optimal width via MCU seam coherence")
    p_orp.add_argument("--out", required=True, type=Path)

    # 7. web-audit
    p_web = sub.add_parser("web-audit", help="Detect automated scraping/burst activity in gateway logs")
    p_web.add_argument("--log", required=True, type=Path)
    p_web.add_argument("--opening", default="2026-07-15T10:00:00")

    # 8. serve
    p_srv = sub.add_parser("serve", help="Launch interactive Web Workbench for a case JSON")
    p_srv.add_argument("--case-json", required=True, type=Path)
    p_srv.add_argument("--port", type=int, default=8765)

    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    if args.cmd == "acquire":
        vault = EvidenceVault(args.case_dir)
        rec = vault.acquire(args.source, args.ev_id, args.desc)
        print(json.dumps(asdict(rec), indent=2, ensure_ascii=False))
    elif args.cmd == "verify":
        vault = EvidenceVault(args.case_dir)
        print(json.dumps(vault.verify_all(), indent=2, ensure_ascii=False))
    elif args.cmd == "fs-analyze":
        raw = args.image.read_bytes()
        parts = parse_partitions(raw)
        offset = parts[0].start_lba * 512 if parts else 0
        analyzer = FAT32Analyzer(raw, partition_offset=offset)
        entries = analyzer.list_entries(recover_dir=args.recover_dir)
        hits = analyzer.keyword_search(args.keywords) if args.keywords else []
        out = {
            "partitions": [asdict(x) for x in parts],
            "fat32_info": asdict(analyzer.info),
            "entries": [asdict(e) for e in entries],
            "keyword_hits": [asdict(h) for h in hits],
            "unallocated_entropy": analyzer.unallocated_entropy_summary(),
        }
        print(json.dumps(out, indent=2, ensure_ascii=False))
    elif args.cmd == "ntfs-analyze":
        raw = args.image.read_bytes()
        ntfs = NTFSAnalyzer(raw, mft_offset=args.mft_offset, cluster_size=args.cluster_size)
        recs = ntfs.parse_mft_records(recover_dir=args.recover_dir)
        print(json.dumps([asdict(r) for r in recs], indent=2, ensure_ascii=False))
    elif args.cmd == "carve":
        engine = CarvingEngine(args.image.read_bytes(), block_size=args.block_size)
        summary = engine.carve(mode=args.mode, output_dir=args.out_dir)
        print(json.dumps(asdict(summary), indent=2, ensure_ascii=False))
    elif args.cmd == "orphan-jpg":
        frag_bytes = args.fragment.read_bytes()
        if args.auto_width:
            est = estimate_orphaned_jpeg_geometry(frag_bytes, height=args.height)
            best = est["best_reconstruction"]
            args.out.write_bytes(best["rebuilt_jpeg"])
            print(json.dumps({
                "estimated_width": est["estimated_width"],
                "best_norm_discontinuity": est["best_norm_discontinuity"],
                "candidates": est["candidates"],
                "sha256": best["sha256"],
            }, indent=2))
        else:
            res = reconstruct_orphaned_jpeg(frag_bytes, width=args.width, height=args.height)
            args.out.write_bytes(res["rebuilt_jpeg"])
            print(json.dumps({k: v for k, v in res.items() if k not in ("rebuilt_jpeg", "preview_png")}, indent=2))
    elif args.cmd == "web-audit":
        res = analyze_web_logs(args.log.read_text(encoding="utf-8"), opening_time=args.opening)
        print(json.dumps(res, indent=2, ensure_ascii=False))
    elif args.cmd == "serve":
        serve_dashboard(args.case_json, port=args.port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
