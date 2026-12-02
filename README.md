# ForenSight — Integrated Digital Forensics & Data Recovery Suite

**Author:** Xu Shilin (徐诗霖, Student ID: `202622080929`)  
**Course:** Data Recovery and Digital Forensics (DRDF), University of Electronic Science and Technology of China (UESTC)

## Overview

**ForenSight** is a modular, Python-based digital forensics and data recovery software suite built directly around the core curriculum of *Data Recovery and Digital Forensics*:

1. **Evidence Preservation & Chain of Custody (`forensight/evidence.py`)** — ACPO / NIST SP 800-86 compliant intake, streaming MD5/SHA-1/SHA-256 hashing, read-only working-copy creation, and tamper-evident JSON Chain-of-Custody manifest.
2. **Partition & FAT32 File System Analyzer (`forensight/filesystem.py`)** — MBR/GPT partition table parsing, FAT32 BPB/FAT/Root Directory & LFN (`0x0F`) traversal, `0xE5` deleted-file metadata recovery, unallocated-space keyword search, and Shannon entropy wiping detection.
3. **Advanced File Carving & Orphaned JPEG Reconstruction (`forensight/carving.py`)** — Classic Header-Footer carving, Garfinkel's BGC, Heuristic-Pruned Out-of-Order Bi-fragmentation Gap Carving (**Heuristic-OOBGC**) with exact Baseline JPEG Huffman MCU validation, PNG chunk CRC-32 validation, ZIP EOCD exact-size validation, plus header-less Orphaned JPEG fragment reconstruction.
4. **Web Log & LLM/Agent Forensics (`forensight/timeline.py`)** — Gateway access-log burst/RPS & pre-opening automation detection (Chapter 2) and multi-source LLM Agent + Database `COMMIT`/`ROLLBACK` transaction correlation with claim evaluation (Week 4).
5. **Automated Reporting & Interactive Web Workbench (`forensight/report_gen.py`, `forensight/web_ui.py`)** — Self-contained HTML/JSON case reports and a zero-dependency dark-mode Web GUI (`http.server`).

## Quick Start

```bash
# Run unit & integration tests
python3 -m unittest discover -s tests -v

# Run full end-to-end forensic case demonstration
python3 scripts/run_full_demo.py

# Launch interactive Web Workbench on generated case
python3 -m forensight serve --case-json ../report/artifacts/demo_case/case_results.json --port 8765
```

## CLI Subcommands

```bash
python3 -m forensight acquire    --case-dir ./case --source disk.img --id EV-01
python3 -m forensight verify     --case-dir ./case
python3 -m forensight fs-analyze --image disk.img --recover-dir ./out --keywords SECRET
python3 -m forensight carve      --image disk.img --mode heuristic-oobgc --out-dir ./carved
python3 -m forensight orphan-jpg --fragment frag.bin --width 256 --height 256 --out rebuilt.jpg
python3 -m forensight web-audit  --log access.log --opening 2026-07-15T10:00:00
python3 -m forensight serve      --case-json case_results.json --port 8765
```
