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
        ent = abs(-sum((c / n) * math.log2(c / n) for c in counts if c > 0))
        return {
            "checked_clusters": checked,
            "zero_ratio": round(zero_clusters / max(1, checked), 4),
            "shannon_entropy": round(ent, 4),
        }


# =============================================================================
# NTFS $MFT, Data Run & Timestomping Forensic Analyzer (FileSystem.pptx S19-34)
# =============================================================================

_WINDOWS_TICKS_PER_SEC = 10_000_000
_EPOCH_DIFF_SECS = 11_644_473_600  # 1601-01-01 to 1970-01-01


@dataclass
class NTFSMFTRecord:
    record_index: int
    filename: str
    is_allocated: bool
    is_directory: bool
    is_resident_data: bool
    logical_size: int
    si_created_utc: str
    si_modified_utc: str
    fn_created_utc: str
    fn_modified_utc: str
    timestomp_suspected: bool
    timestomp_delta_sec: float
    data_runs: List[Tuple[int, int]]  # list of (start_lcn, length_clusters)
    recovered_bytes: int = 0
    recovered_sha256: Optional[str] = None
    note: str = ""


def filetime_to_utc(ft: int) -> Tuple[str, float]:
    """Convert 64-bit Windows FILETIME (100-ns since 1601-01-01) to ISO UTC & Unix epoch."""
    if ft <= 0:
        return "N/A", 0.0
    unix_ts = (ft / _WINDOWS_TICKS_PER_SEC) - _EPOCH_DIFF_SECS
    if unix_ts < 0 or unix_ts > 4102444800:
        return "OUT_OF_RANGE", unix_ts
    from datetime import datetime, timezone
    dt = datetime.fromtimestamp(unix_ts, tz=timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ"), unix_ts


def decode_ntfs_data_runs(run_bytes: bytes) -> List[Tuple[int, int]]:
    """
    Decode NTFS non-resident $DATA runlist (e.g., 32 39 01 C5 FE 0B -> LCN=0x0BFEC5, len=0x139).
    Returns list of (absolute_lcn, cluster_count) tuples.
    """
    runs: List[Tuple[int, int]] = []
    pos = 0
    cur_lcn = 0
    n = len(run_bytes)
    while pos < n:
        hdr = run_bytes[pos]
        pos += 1
        if hdr == 0x00:
            break
        len_sz = hdr & 0x0F
        off_sz = (hdr >> 4) & 0x0F
        if len_sz == 0 or pos + len_sz + off_sz > n:
            break
        run_len = int.from_bytes(run_bytes[pos : pos + len_sz], "little", signed=False)
        pos += len_sz
        if off_sz > 0:
            lcn_delta = int.from_bytes(run_bytes[pos : pos + off_sz], "little", signed=True)
            pos += off_sz
            cur_lcn += lcn_delta
            runs.append((cur_lcn, run_len))
        else:
            # Sparse run
            runs.append((-1, run_len))
    return runs


def parse_ntfs_bitmap(bitmap_bytes: bytes, max_clusters: int) -> Dict[str, int]:
    """Parse NTFS $Bitmap bitfield (bit=1 allocated, bit=0 unallocated)."""
    alloc = 0
    unalloc = 0
    for c in range(max_clusters):
        byte_idx = c >> 3
        if byte_idx >= len(bitmap_bytes):
            break
        bit = (bitmap_bytes[byte_idx] >> (c & 7)) & 1
        if bit:
            alloc += 1
        else:
            unalloc += 1
    return {"total_clusters": alloc + unalloc, "allocated": alloc, "unallocated": unalloc}


def classify_buffer_entropy(buf: bytes) -> Dict[str, object]:
    """Compute Shannon entropy & zero ratio on raw cluster bytes to detect wiping/encryption."""
    if not buf:
        return {"size": 0, "zero_ratio": 0.0, "shannon_entropy": 0.0, "classification": "EMPTY"}
    counts = [0] * 256
    for b in buf:
        counts[b] += 1
    n = len(buf)
    zero_ratio = counts[0] / n
    ent = abs(-sum((c / n) * math.log2(c / n) for c in counts if c > 0))
    if zero_ratio > 0.99:
        cls = "ZERO_WIPED"
    elif ent > 7.95:
        cls = "CSPRNG_WIPED_OR_ENCRYPTED"
    elif ent > 7.20:
        cls = "COMPRESSED_MEDIA_REMNANT"
    else:
        cls = "STRUCTURED_PLAINTEXT_OR_METADATA"
    return {
        "size": n,
        "zero_ratio": round(zero_ratio, 4),
        "shannon_entropy": round(ent, 4),
        "classification": cls,
    }


class NTFSAnalyzer:
    """
    Read-only NTFS $MFT & Data Run forensic parser.
    Supports:
      - Resident & Non-Resident $DATA (0x80) deleted file recovery.
      - MACE timestamp comparison ($STANDARD_INFORMATION 0x10 vs $FILE_NAME 0x30)
        to detect anti-forensic timestomping.
    """

    def __init__(self, volume_bytes: bytes, mft_offset: int, cluster_size: int = 4096, mft_record_size: int = 1024):
        self.data = volume_bytes
        self.mft_offset = mft_offset
        self.cluster_size = cluster_size
        self.record_size = mft_record_size

    def parse_mft_records(self, max_records: int = 64, recover_dir: Optional[Path] = None) -> List[NTFSMFTRecord]:
        if recover_dir:
            recover_dir.mkdir(parents=True, exist_ok=True)
        out: List[NTFSMFTRecord] = []

        for idx in range(max_records):
            off = self.mft_offset + idx * self.record_size
            if off + self.record_size > len(self.data):
                break
            rec = self.data[off : off + self.record_size]
            if rec[0:4] != b"FILE":
                continue

            attr_off = struct.unpack_from("<H", rec, 0x14)[0]
            flags = struct.unpack_from("<H", rec, 0x16)[0]
            is_alloc = bool(flags & 0x01)
            is_dir = bool(flags & 0x02)

            si_c = si_m = fn_c = fn_m = "N/A"
            si_c_ts = fn_c_ts = 0.0
            fname = f"MFT_{idx}"
            is_res = True
            logical_sz = 0
            runs: List[Tuple[int, int]] = []
            payload = b""

            p = attr_off
            while p + 16 <= self.record_size:
                atype = struct.unpack_from("<I", rec, p)[0]
                if atype == 0xFFFFFFFF:
                    break
                alen = struct.unpack_from("<I", rec, p + 4)[0]
                if alen < 16 or p + alen > self.record_size:
                    break
                non_res = rec[p + 8]

                if atype == 0x10 and non_res == 0:  # $STANDARD_INFORMATION
                    coff = struct.unpack_from("<H", rec, p + 20)[0]
                    body = rec[p + coff : p + alen]
                    if len(body) >= 16:
                        si_c, si_c_ts = filetime_to_utc(struct.unpack_from("<Q", body, 0)[0])
                        si_m, _ = filetime_to_utc(struct.unpack_from("<Q", body, 8)[0])
                elif atype == 0x30 and non_res == 0:  # $FILE_NAME
                    coff = struct.unpack_from("<H", rec, p + 20)[0]
                    body = rec[p + coff : p + alen]
                    if len(body) >= 66:
                        fn_c, fn_c_ts = filetime_to_utc(struct.unpack_from("<Q", body, 8)[0])
                        fn_m, _ = filetime_to_utc(struct.unpack_from("<Q", body, 16)[0])
                        name_chars = body[64]
                        raw_nm = body[66 : 66 + name_chars * 2]
                        fname = raw_nm.decode("utf-16le", errors="replace")
                elif atype == 0x80:  # $DATA
                    if non_res == 0:
                        is_res = True
                        clen = struct.unpack_from("<I", rec, p + 16)[0]
                        coff = struct.unpack_from("<H", rec, p + 20)[0]
                        logical_sz = clen
                        payload = rec[p + coff : p + coff + clen]
                    else:
                        is_res = False
                        run_off = struct.unpack_from("<H", rec, p + 32)[0]
                        logical_sz = struct.unpack_from("<Q", rec, p + 48)[0]
                        runs = decode_ntfs_data_runs(rec[p + run_off : p + alen])
                        buf = bytearray()
                        for lcn, cnt in runs:
                            if lcn >= 0:
                                byte_start = lcn * self.cluster_size
                                byte_end = byte_start + cnt * self.cluster_size
                                buf.extend(self.data[byte_start:byte_end])
                        payload = bytes(buf[:logical_sz])

                p += alen

            # Detect MACE Timestomping ($SI backdated earlier than kernel-managed $FN)
            delta_sec = round(si_c_ts - fn_c_ts, 2) if (si_c_ts > 0 and fn_c_ts > 0) else 0.0
            timestomp = (si_c_ts > 0 and fn_c_ts > 0 and (fn_c_ts - si_c_ts) > 60.0)
            notes = []
            if not is_alloc:
                notes.append("Deleted MFT record recovered (" + ("resident $DATA" if is_res else "non-resident DataRuns") + ")")
            if timestomp:
                notes.append(f"TIMESTOMP_ALERT: $SI.Created precedes $FN.Created by {abs(delta_sec):.0f}s")

            sha = hashlib.sha256(payload).hexdigest() if payload else None
            if not is_alloc and payload and recover_dir:
                safe = re.sub(r"[^A-Za-z0-9._-]", "_", fname)
                (recover_dir / f"ntfs_recovered_{safe}").write_bytes(payload)

            out.append(NTFSMFTRecord(
                record_index=idx,
                filename=fname,
                is_allocated=is_alloc,
                is_directory=is_dir,
                is_resident_data=is_res,
                logical_size=logical_sz,
                si_created_utc=si_c,
                si_modified_utc=si_m,
                fn_created_utc=fn_c,
                fn_modified_utc=fn_m,
                timestomp_suspected=timestomp,
                timestomp_delta_sec=delta_sec,
                data_runs=runs,
                recovered_bytes=len(payload),
                recovered_sha256=sha,
                note="; ".join(notes),
            ))
        return out
