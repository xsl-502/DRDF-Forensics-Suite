# ForenSight v1.2 — Integrated Digital Forensics & Data Recovery Suite

**Author:** Xu Shilin (徐诗霖, Student ID: `202622080929`)  
**Course:** Data Recovery and Digital Forensics (DRDF), University of Electronic Science and Technology of China (UESTC)  
**Repository:** https://github.com/xsl-502/DRDF-Forensics-Suite

## Overview

**ForenSight v1.2** is a modular, Python-based digital forensics and data recovery software suite built directly around the core curriculum of *Data Recovery and Digital Forensics*:

1. **Evidence Preservation & Chain of Custody (`forensight/evidence.py`)**
   - ACPO / NIST SP 800-86 compliant intake with streaming 1 MiB MD5, SHA-1, and SHA-256 digests.
   - Read-only working-copy enforcement (`chmod 0444`) and tamper-evident JSON Chain-of-Custody manifest (`chain_of_custody.json`) with single-bit tamper detection.
2. **Cross-Filesystem & Partition Analyzer (`forensight/filesystem.py`)**
   - **MBR & GPT** partition table parsing.
   - **FAT32** BPB/FAT/Root Directory & LFN (`0x0F`) traversal, `0xE5` deleted-file metadata recovery (with cleared-FAT contiguous fallback), and unallocated keyword search.
   - **NTFS** `$MFT` (`FILE` record) parser supporting deleted **resident** (`0x80`) and **non-resident DataRun** decoding, `$Bitmap` allocation analysis, and **MACE Timestomping detection** (`$STANDARD_INFORMATION` `0x10` vs. `$FILE_NAME` `0x30` clock-drift alerts).
   - **Anti-Forensic Wiping Classifier** using Shannon entropy $H(X)$ and zero-byte ratios (`ZERO_WIPED`, `STRUCTURED_PLAINTEXT_OR_METADATA`, `COMPRESSED_MEDIA_REMNANT`, `CSPRNG_WIPED_OR_ENCRYPTED`).
3. **Advanced File Carving & Orphaned JPEG Reconstruction (`forensight/carving.py`)**
   - Multi-mode carving engine: `header-footer`, `bgc` (Garfinkel 2007), `naive-oobgc`, and **`heuristic-oobgc`** (Proposed Structural-Pruned Out-of-Order Bi-fragmentation Gap Carving).
   - Pluggable two-stage validators: **Exact Baseline JPEG Huffman MCU-count validator** (eliminating `libjpeg` fault-tolerant false positives), PNG chunk IEEE 802.3 CRC-32 validator, and ZIP EOCD exact-size + CRC-32 validator.
   - **Orphaned JPEG Header Reconstructor & Automatic Width Estimator (`--auto-width`)**: synthesizes ITU-T T.81 standard `DQT`/`SOF0`/`DHT`/`SOS` headers and automatically infers true image width $W^*$ by minimizing inter-MCU-row spatial discontinuity $D(W)$.
4. **Web Log Automation & LLM/Agent Forensics (`forensight/timeline.py`)**
   - Gateway access-log burst rate (Peak RPS), HTTP 200 response-size business classification, multi-target enumeration, and pre-opening direct API call detection (Course Chapter 2).
   - Multi-source LLM Agent + Background Job + Database `COMMIT`/`ROLLBACK` transaction correlation with 3-tier forensic claim evaluation (`SUPPORTED` / `REFUTED` / `INSUFFICIENT_EVIDENCE` + automated missing-evidence preservation requests, Course Week 4).
5. **Automated Reporting & Interactive Web Workbench (`forensight/report_gen.py`, `forensight/web_ui.py`, `forensight/cli.py`)**
   - Self-contained dark-mode HTML & JSON forensic case bundles and a zero-dependency interactive Web SPA (`http.server`).

## Quick Start

```bash
# 1. Run all 8 unit & integration tests
python3 -m unittest discover -s tests -v

# 2. Run comprehensive 5-experiment evaluation & generate figures/reports
MPLCONFIGDIR=/tmp/mpl python3 scripts/run_full_demo.py

# 3. Launch interactive Web Workbench on generated case
python3 -m forensight serve --case-json ../report/artifacts/demo_case/case_results.json --port 8765
```

## CLI Subcommands

```bash
python3 -m forensight acquire      --case-dir ./case --source disk.img --id EV-01
python3 -m forensight verify       --case-dir ./case
python3 -m forensight fs-analyze   --image fat32.img --recover-dir ./out --keywords SECRET
python3 -m forensight ntfs-analyze --image ntfs.img --mft-offset 8192 --recover-dir ./out_ntfs
python3 -m forensight carve        --image frag.img --mode heuristic-oobgc --out-dir ./carved
python3 -m forensight orphan-jpg   --fragment orphan.bin --auto-width --height 192 --out rebuilt.jpg
python3 -m forensight web-audit    --log access.log --opening 2026-07-15T10:00:00
python3 -m forensight serve        --case-json case_results.json --port 8765
```
