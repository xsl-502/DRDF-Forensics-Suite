"""
Module 2: Partition Table & File System Forensic Analyzer.

Aligned with Course Lecture (FileSystem.pptx):
  - Volume Analysis: MBR (LBA 0) & GPT (LBA 1) partition table parsing.
  - FAT32 File System Analysis: BPB parsing, FAT cluster-chain traversal,
    FDT / Root & Subdirectory traversal with LFN (0x0F) reassembly.
  - Deleted File Detection (0xE5) & Metadata-Based Recovery with SHA-256.
  - Unallocated Space Keyword / Regex Search & Wiping-Pattern Entropy Check.
"""

from __future__ import annotations

import hashlib
import math
import re
import struct
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple


@dataclass
class PartitionEntry:
    index: int
    scheme: str  # "MBR" or "GPT"
    type_code: str
    start_lba: int
    size_sectors: int
    bootable: bool = False
    name: str = ""


@dataclass
class FAT32Info:
    oem_name: str
    volume_label: str
    bytes_per_sector: int
    sectors_per_cluster: int
    cluster_size: int
    reserved_sectors: int
    num_fats: int
    fat_size_sectors: int
    total_sectors: int
    root_cluster: int
    fat_start_offset: int
    data_start_offset: int
    total_clusters: int
    allocated_clusters: int
    unallocated_clusters: int


@dataclass
class DirectoryEntry:
    name: str
    short_name: str
    path: str
    is_dir: bool
    is_deleted: bool
    start_cluster: int
    size_bytes: int
    created_time: str
    modified_time: str
    recovered_sha256: Optional[str] = None
    recovered_bytes: int = 0
    note: str = ""


@dataclass
class KeywordHit:
    keyword: str
    offset: int
    cluster: int
    allocated: bool
    context: str


def parse_partitions(data: bytes) -> List[PartitionEntry]:
    """Parse MBR (sector 0) and GPT (sector 1) partition tables if present."""
    entries: List[PartitionEntry] = []
    if len(data) < 512 or data[510:512] != b"\x55\xaa":
        return entries

    # Check if this is a raw FAT32 superfloppy VBR (no MBR)
    if data[82:90] == b"FAT32   ":
        return entries

    # Check GPT header at LBA 1
    if len(data) >= 1024 and data[512:520] == b"EFI PART":
        part_lba = struct.unpack_from("<Q", data, 512 + 72)[0]
        num_parts = struct.unpack_from("<I", data, 512 + 80)[0]
        entry_sz = struct.unpack_from("<I", data, 512 + 84)[0]
        base = part_lba * 512
        for i in range(min(num_parts, 128)):
            off = base + i * entry_sz
            if off + entry_sz > len(data):
                break
            type_guid = data[off : off + 16]
            if type_guid == b"\x00" * 16:
                continue
            first_lba, last_lba = struct.unpack_from("<QQ", data, off + 32)
            name_raw = data[off + 56 : off + 128]
            name = name_raw.decode("utf-16le", errors="ignore").rstrip("\x00")
            entries.append(PartitionEntry(
                index=i,
                scheme="GPT",
                type_code=type_guid.hex()[:16],
                start_lba=first_lba,
                size_sectors=last_lba - first_lba + 1,
                name=name,
            ))
        return entries

    # Standard 4-entry MBR partition table at offset 446
    for i in range(4):
        off = 446 + i * 16
        boot = data[off]
        ptype = data[off + 4]
        lba_start, sec_cnt = struct.unpack_from("<II", data, off + 8)
        if ptype != 0 and sec_cnt > 0:
            entries.append(PartitionEntry(
                index=i,
                scheme="MBR",
                type_code=f"0x{ptype:02X}",
                start_lba=lba_start,
                size_sectors=sec_cnt,
                bootable=(boot == 0x80),
            ))
    return entries


def _decode_fat_datetime(date_val: int, time_val: int) -> str:
    if date_val == 0:
        return "N/A"
    year = ((date_val >> 9) & 0x7F) + 1980
    month = (date_val >> 5) & 0x0F
    day = date_val & 0x1F
    hour = (time_val >> 11) & 0x1F
    minute = (time_val >> 5) & 0x3F
    sec = (time_val & 0x1F) * 2
    return f"{year:04d}-{month:02d}-{day:02d} {hour:02d}:{minute:02d}:{sec:02d}"


class FAT32Analyzer:
    """Read-only FAT32 forensic parser, deleted file recoverer, and unallocated scanner."""

    def __init__(self, image_bytes: bytes, partition_offset: int = 0):
        self.data = image_bytes
        self.base = partition_offset
        self.info = self._parse_bpb()

    def _parse_bpb(self) -> FAT32Info:
        bpb = self.data[self.base : self.base + 512]
        if len(bpb) < 512 or bpb[510:512] != b"\x55\xaa":
            raise ValueError("Invalid FAT32 boot sector signature (missing 0x55AA).")
        oem = bpb[3:11].decode("ascii", errors="replace").strip()
        bps = struct.unpack_from("<H", bpb, 11)[0]
        spc = bpb[13]
        res = struct.unpack_from("<H", bpb, 14)[0]
        nfats = bpb[16]
        tot16 = struct.unpack_from("<H", bpb, 19)[0]
        tot32 = struct.unpack_from("<I", bpb, 32)[0]
        total_sec = tot16 or tot32
        fatsz16 = struct.unpack_from("<H", bpb, 22)[0]
        fatsz32 = struct.unpack_from("<I", bpb, 36)[0]
        fatsz = fatsz16 or fatsz32
        root_clus = struct.unpack_from("<I", bpb, 44)[0]
        label = bpb[71:82].decode("ascii", errors="replace").strip()

        fat_start = self.base + res * bps
        data_start = self.base + (res + nfats * fatsz) * bps
        cluster_size = bps * spc
        data_sectors = max(0, total_sec - (res + nfats * fatsz))
        total_clusters = data_sectors // spc if spc else 0

        # Count allocated vs unallocated clusters in FAT1
        alloc = 0
        unalloc = 0
        for c in range(2, min(total_clusters + 2, (fatsz * bps) // 4)):
            entry = struct.unpack_from("<I", self.data, fat_start + c * 4)[0] & 0x0FFFFFFF
            if entry == 0:
                unalloc += 1
            else:
                alloc += 1

        return FAT32Info(
            oem_name=oem,
            volume_label=label,
            bytes_per_sector=bps,
            sectors_per_cluster=spc,
            cluster_size=cluster_size,
            reserved_sectors=res,
            num_fats=nfats,
            fat_size_sectors=fatsz,
            total_sectors=total_sec,
            root_cluster=root_clus,
            fat_start_offset=fat_start,
            data_start_offset=data_start,
            total_clusters=total_clusters,
            allocated_clusters=alloc,
            unallocated_clusters=unalloc,
        )

    def cluster_offset(self, cluster: int) -> int:
        return self.info.data_start_offset + (cluster - 2) * self.info.cluster_size

    def fat_entry(self, cluster: int) -> int:
        off = self.info.fat_start_offset + cluster * 4
        if off + 4 > len(self.data):
            return 0x0FFFFFFF
        return struct.unpack_from("<I", self.data, off)[0] & 0x0FFFFFFF

    def read_cluster_chain(self, start_cluster: int, max_size: Optional[int] = None) -> Tuple[bytes, bool]:
        """
        Follow FAT chain from start_cluster. If FAT entry is 0 (cleared upon deletion),
        fall back to contiguous cluster assumption up to max_size.
        Returns (raw_bytes, used_contiguous_fallback).
        """
        if start_cluster < 2:
            return b"", False

        csz = self.info.cluster_size
        first_fat = self.fat_entry(start_cluster)
        if first_fat == 0:
            # FAT chain cleared (deleted file): read contiguous clusters
            n_bytes = max_size if (max_size is not None and max_size > 0) else csz
            off = self.cluster_offset(start_cluster)
            return self.data[off : off + n_bytes], True

        out = bytearray()
        cur = start_cluster
        visited = set()
        while 2 <= cur < 0x0FFFFFF8 and cur not in visited:
            visited.add(cur)
            off = self.cluster_offset(cur)
            out.extend(self.data[off : off + csz])
            if max_size is not None and len(out) >= max_size:
                break
            nxt = self.fat_entry(cur)
            if nxt == 0:
                break
            cur = nxt
        raw = bytes(out)
        if max_size is not None:
            raw = raw[:max_size]
        return raw, False

    def list_entries(self, recover_dir: Optional[Path] = None) -> List[DirectoryEntry]:
        """Traverse root directory (including 0xE5 deleted entries and LFN records)."""
        if recover_dir:
            recover_dir.mkdir(parents=True, exist_ok=True)
        root_raw, _ = self.read_cluster_chain(self.info.root_cluster)
        entries: List[DirectoryEntry] = []
        lfn_parts: List[Tuple[int, str]] = []

        for i in range(0, len(root_raw), 32):
            rec = root_raw[i : i + 32]
            if len(rec) < 32 or rec[0] == 0x00:
                break
            attr = rec[11]
            # LFN entry (active or deleted)
            if attr == 0x0F:
                seq = rec[0] & 0x1F
                raw_chars = rec[1:11] + rec[14:26] + rec[28:32]
                txt = raw_chars.decode("utf-16le", errors="ignore").split("\x00", 1)[0]
                lfn_parts.append((seq, txt))
                continue

            # Skip volume label entries
            if attr & 0x08:
                lfn_parts.clear()
                continue

            is_deleted = (rec[0] == 0xE5)
            is_dir = bool(attr & 0x10)
            raw_name = (b"?" + rec[1:8]) if is_deleted else rec[0:8]
            ext = rec[8:11]
            short_base = raw_name.decode("ascii", errors="replace").strip()
            short_ext = ext.decode("ascii", errors="replace").strip()
            short_name = f"{short_base}.{short_ext}" if short_ext else short_base

            if lfn_parts:
                lfn_parts.sort(key=lambda x: x[0])
                full_name = "".join(p[1] for p in lfn_parts)
                lfn_parts.clear()
            else:
                full_name = short_name

            clus_hi = struct.unpack_from("<H", rec, 20)[0]
            clus_lo = struct.unpack_from("<H", rec, 26)[0]
            start_clus = (clus_hi << 16) | clus_lo
            size_bytes = struct.unpack_from("<I", rec, 28)[0]
            ctime = _decode_fat_datetime(
                struct.unpack_from("<H", rec, 16)[0],
                struct.unpack_from("<H", rec, 14)[0],
            )
            mtime = _decode_fat_datetime(
                struct.unpack_from("<H", rec, 24)[0],
                struct.unpack_from("<H", rec, 22)[0],
            )

            entry = DirectoryEntry(
                name=full_name,
                short_name=short_name,
                path="/" + full_name,
                is_dir=is_dir,
                is_deleted=is_deleted,
                start_cluster=start_clus,
                size_bytes=size_bytes,
                created_time=ctime,
                modified_time=mtime,
            )

            if not is_dir and start_clus >= 2 and size_bytes > 0:
                content, used_fallback = self.read_cluster_chain(start_clus, size_bytes)
                entry.recovered_bytes = len(content)
                entry.recovered_sha256 = hashlib.sha256(content).hexdigest()
                if is_deleted:
                    entry.note = "FAT cleared; contiguous fallback recovery" if used_fallback else "Recovered via intact FAT"
                    if recover_dir:
                        safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", full_name)
                        (recover_dir / f"recovered_{safe_name}").write_bytes(content)

            entries.append(entry)

        return entries

    def keyword_search(self, keywords: List[str], context_bytes: int = 36) -> List[KeywordHit]:
        """Search raw image data area for ASCII/UTF-8 keywords and tag allocation status."""
        hits: List[KeywordHit] = []
        data_area = self.data[self.info.data_start_offset :]
        for kw in keywords:
            pat = kw.encode("utf-8")
            start = 0
            while True:
                idx = data_area.find(pat, start)
                if idx == -1:
                    break
                abs_off = self.info.data_start_offset + idx
                cluster = 2 + (idx // self.info.cluster_size)
                allocated = (self.fat_entry(cluster) != 0)
                ctx_raw = data_area[max(0, idx - context_bytes) : idx + len(pat) + context_bytes]
                ctx = "".join(chr(b) if 32 <= b < 127 else "." for b in ctx_raw)
                hits.append(KeywordHit(
                    keyword=kw,
                    offset=abs_off,
                    cluster=cluster,
                    allocated=allocated,
                    context=ctx,
                ))
                start = idx + len(pat)
        return hits

    def unallocated_entropy_summary(self) -> Dict[str, float]:
        """Estimate Shannon entropy of unallocated clusters to detect wiping tools (Slide 40)."""
        sample_bytes = bytearray()
        zero_clusters = 0
        checked = 0
        for c in range(2, min(self.info.total_clusters + 2, 512)):
            if self.fat_entry(c) == 0:
                checked += 1
                off = self.cluster_offset(c)
                blk = self.data[off : off + self.info.cluster_size]
                if all(b == 0 for b in blk):
                    zero_clusters += 1
                if len(sample_bytes) < 65536:
                    sample_bytes.extend(blk)
        if not sample_bytes:
            return {"checked_clusters": 0, "zero_ratio": 0.0, "shannon_entropy": 0.0}
        counts = [0] * 256
        for b in sample_bytes:
            counts[b] += 1
        n = len(sample_bytes)
        ent = -sum((c / n) * math.log2(c / n) for c in counts if c > 0)
        return {
            "checked_clusters": checked,
            "zero_ratio": round(zero_clusters / max(1, checked), 4),
            "shannon_entropy": round(ent, 4),
        }
