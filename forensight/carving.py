"""
Module 3: Advanced File Carving, Out-of-Order Gap Carving & Orphaned JPEG Reconstruction.

Aligned with Course Lectures (FileCarving.pptx & Carving Orphaned JPEG File Fragments.pptx):
  - Two-stage Pluggable Validators:
      * JPEG: Marker segment parse + Exact Baseline Huffman MCU-count validator + Pillow decode.
      * PNG : Chunk chain walk + IEEE 802.3 CRC-32 + Pillow decode.
      * ZIP : EOCD exact-size invariant (cd_off + cd_size == eocd_pos) + ZipFile.testzip().
  - Carving Engines:
      * Header-Footer (contiguous)
      * Bi-fragmentation Gap Carving (BGC, in-order)
      * Heuristic-Pruned Out-of-Order Gap Carving (Heuristic-OOBGC)
  - Orphaned JPEG Fragment Reconstructor:
      * Rebuilds a valid Baseline JPEG container using ITU-T T.81 Standard Huffman Tables
        and Standard Quantization Tables (quality ~85) for header-less entropy fragments.
"""

from __future__ import annotations

import hashlib
import io
import struct
import time
import zipfile
import zlib
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from PIL import Image, ImageFile

ImageFile.LOAD_TRUNCATED_IMAGES = False

JPEG_SOI = b"\xff\xd8\xff"
JPEG_EOI = b"\xff\xd9"
PNG_SIG = b"\x89PNG\r\n\x1a\n"
PNG_IEND = b"IEND\xaeB`\x82"
ZIP_LFH = b"PK\x03\x04"
ZIP_EOCD = b"PK\x05\x06"
FOREIGN_HEADERS = (JPEG_SOI, PNG_SIG, ZIP_LFH, b"%PDF-")


@dataclass
class CarvedArtifact:
    artifact_id: str
    file_type: str
    size_bytes: int
    sha256: str
    fragments: List[Tuple[int, int]]
    gap_blocks: int
    order: str
    algorithm: str
    saved_path: Optional[str] = None


@dataclass
class CarvingSummary:
    algorithm: str
    block_size: int
    total_blocks: int
    elapsed_ms: float
    candidates_tested: int
    fast_rejected: int
    full_validations: int
    artifacts: List[CarvedArtifact]


class BaseValidator:
    file_type: str = "bin"
    header_sig: bytes = b""
    footer_sig: bytes = b""

    def fast_check(self, data: bytes) -> bool:
        return data.startswith(self.header_sig) and self.footer_sig in data

    def full_validate(self, data: bytes) -> bool:
        raise NotImplementedError

    def trim_footer(self, data: bytes, footer_off: int, last_blk_start: int) -> bytes:
        return data[: last_blk_start + footer_off + len(self.footer_sig)]


class JPEGValidator(BaseValidator):
    file_type = "jpg"
    header_sig = JPEG_SOI
    footer_sig = JPEG_EOI

    @staticmethod
    def find_sos_offset(data: bytes) -> Optional[int]:
        n = len(data)
        if n < 20 or not data.startswith(b"\xff\xd8"):
            return None
        pos = 2
        has_sof = has_dqt = has_dht = False
        while pos + 4 <= n:
            if data[pos] != 0xFF:
                return None
            while pos < n and data[pos] == 0xFF:
                pos += 1
            if pos >= n:
                return None
            marker = data[pos]
            pos += 1
            if marker in (0xD8, 0xD9, 0x01) or (0xD0 <= marker <= 0xD7):
                if marker == 0xD9:
                    return None
                continue
            if pos + 2 > n:
                return None
            seg_len = struct.unpack_from(">H", data, pos)[0]
            if seg_len < 2 or pos + seg_len > n:
                return None
            if marker in (0xC0, 0xC1, 0xC2):
                has_sof = True
            elif marker == 0xDB:
                has_dqt = True
            elif marker == 0xC4:
                has_dht = True
            elif marker == 0xDA:
                return (pos + seg_len) if (has_sof and has_dqt and has_dht) else None
            pos += seg_len
        return None

    @staticmethod
    def scan_entropy_valid(data: bytes, sos_offset: int) -> bool:
        n = len(data)
        i = sos_offset
        while i < n - 1:
            idx = data.find(b"\xff", i)
            if idx == -1 or idx >= n - 1:
                return False
            nxt = data[idx + 1]
            if nxt == 0x00 or (0xD0 <= nxt <= 0xD7):
                i = idx + 2
                continue
            if nxt == 0xD9:
                return idx == n - 2
            return False
        return False

    def fast_check(self, data: bytes) -> bool:
        if len(data) < 64 or not data.startswith(JPEG_SOI) or not data.endswith(JPEG_EOI):
            return False
        sos = self.find_sos_offset(data)
        if sos is None:
            return False
        # SOF0 geometry bound: compressed baseline JPEG does not exceed raw 24-bit RGB size + header
        pos = 2
        while pos + 9 < sos:
            if data[pos] != 0xFF:
                break
            while pos < sos and data[pos] == 0xFF:
                pos += 1
            marker = data[pos]
            pos += 1
            if marker in (0xD8, 0x01) or (0xD0 <= marker <= 0xD7):
                continue
            seg_len = struct.unpack_from(">H", data, pos)[0]
            if marker in (0xC0, 0xC1, 0xC2) and pos + 7 <= sos:
                h, w = struct.unpack_from(">HH", data, pos + 3)
                if len(data) > (w * h * 3) + 8192:
                    return False
                break
            pos += seg_len
        return self.scan_entropy_valid(data, sos)

    @staticmethod
    def _huffman_mcu_exact_validate(data: bytes) -> bool:
        n = len(data)
        if n < 20 or data[:2] != b"\xff\xd8":
            return False
        pos = 2
        width = height = 0
        components: Dict[int, Tuple[int, int]] = {}
        huff_tables: Dict[Tuple[int, int], Dict[Tuple[int, int], int]] = {}
        scan_comps: List[Tuple[int, int, int]] = []
        sos_data_start = -1

        while pos + 4 <= n:
            if data[pos] != 0xFF:
                return False
            while pos < n and data[pos] == 0xFF:
                pos += 1
            if pos >= n:
                return False
            marker = data[pos]
            pos += 1
            if marker in (0xD8, 0x01) or (0xD0 <= marker <= 0xD7):
                continue
            if marker == 0xD9 or pos + 2 > n:
                return False
            seg_len = struct.unpack_from(">H", data, pos)[0]
            seg_end = pos + seg_len
            if seg_len < 2 or seg_end > n:
                return False
            if marker == 0xC0:
                height, width = struct.unpack_from(">HH", data, pos + 3)
                ncomp = data[pos + 7]
                p = pos + 8
                for _ in range(ncomp):
                    components[data[p]] = (data[p + 1] >> 4, data[p + 1] & 0x0F)
                    p += 3
            elif marker == 0xC4:
                p = pos + 2
                while p < seg_end:
                    tc, th = data[p] >> 4, data[p] & 0x0F
                    p += 1
                    counts = data[p : p + 16]
                    p += 16
                    tbl: Dict[Tuple[int, int], int] = {}
                    code = 0
                    for bl in range(1, 17):
                        for _ in range(counts[bl - 1]):
                            if p >= seg_end:
                                return False
                            tbl[(code, bl)] = data[p]
                            p += 1
                            code += 1
                        code <<= 1
                    huff_tables[(tc, th)] = tbl
            elif marker == 0xDA:
                ns = data[pos + 2]
                p = pos + 3
                for _ in range(ns):
                    scan_comps.append((data[p], data[p + 1] >> 4, data[p + 1] & 0x0F))
                    p += 2
                sos_data_start = seg_end
                break
            pos = seg_end

        if sos_data_start < 0 or width <= 0 or height <= 0 or not scan_comps:
            return False
        if data[n - 2 :] != b"\xff\xd9":
            return False
        stream = data[sos_data_start : n - 2].replace(b"\xff\x00", b"\xff")

        max_h = max(h for h, _ in components.values())
        max_v = max(v for _, v in components.values())
        total_mcus = ((width + 8 * max_h - 1) // (8 * max_h)) * ((height + 8 * max_v - 1) // (8 * max_v))

        bit_buf = bit_cnt = byte_idx = 0
        slen = len(stream)

        def dec_sym(tbl):
            nonlocal bit_buf, bit_cnt, byte_idx
            code = 0
            for bl in range(1, 17):
                if bit_cnt == 0:
                    if byte_idx >= slen:
                        return -1
                    bit_buf = stream[byte_idx]
                    byte_idx += 1
                    bit_cnt = 8
                bit_cnt -= 1
                code = (code << 1) | ((bit_buf >> bit_cnt) & 1)
                sym = tbl.get((code, bl))
                if sym is not None:
                    return sym
            return -1

        def skip_bits(k):
            nonlocal bit_buf, bit_cnt, byte_idx
            while k > 0:
                if bit_cnt == 0:
                    if byte_idx >= slen:
                        return False
                    bit_buf = stream[byte_idx]
                    byte_idx += 1
                    bit_cnt = 8
                take = min(k, bit_cnt)
                bit_cnt -= take
                k -= take
            return True

        schedule = []
        for cid, td, ta in scan_comps:
            hf, vf = components[cid]
            dc_t, ac_t = huff_tables.get((0, td)), huff_tables.get((1, ta))
            if dc_t is None or ac_t is None:
                return False
            schedule.extend([(dc_t, ac_t)] * (hf * vf))

        for _ in range(total_mcus):
            for dc_t, ac_t in schedule:
                dc_l = dec_sym(dc_t)
                if dc_l < 0 or dc_l > 11 or (dc_l > 0 and not skip_bits(dc_l)):
                    return False
                k = 1
                while k < 64:
                    rs = dec_sym(ac_t)
                    if rs < 0:
                        return False
                    if rs == 0:
                        break
                    r, s = rs >> 4, rs & 0x0F
                    if s == 0:
                        if r != 15:
                            return False
                        k += 16
                    else:
                        k += r + 1
                        if k > 64 or not skip_bits(s):
                            return False
        return (slen - byte_idx) <= 2

    def full_validate(self, data: bytes) -> bool:
        try:
            if not self._huffman_mcu_exact_validate(data):
                return False
            with Image.open(io.BytesIO(data)) as img:
                if img.format != "JPEG":
                    return False
                img.load()
            return True
        except Exception:
            return False


class PNGValidator(BaseValidator):
    file_type = "png"
    header_sig = PNG_SIG
    footer_sig = PNG_IEND

    def fast_check(self, data: bytes) -> bool:
        n = len(data)
        if n < 57 or not data.startswith(PNG_SIG) or not data.endswith(PNG_IEND):
            return False
        pos = 8
        saw_ihdr = saw_idat = False
        while pos + 12 <= n:
            length = struct.unpack_from(">I", data, pos)[0]
            ctype = data[pos + 4 : pos + 8]
            if pos + 12 + length > n:
                return False
            if ctype == b"IHDR":
                saw_ihdr = True
            elif ctype == b"IDAT":
                saw_idat = True
            elif ctype == b"IEND":
                return saw_ihdr and saw_idat and (pos + 12 + length == n)
            pos += 12 + length
        return False

    def full_validate(self, data: bytes) -> bool:
        n = len(data)
        pos = 8
        try:
            while pos + 12 <= n:
                length = struct.unpack_from(">I", data, pos)[0]
                body = data[pos + 4 : pos + 8 + length]
                if struct.unpack_from(">I", data, pos + 8 + length)[0] != (zlib.crc32(body) & 0xFFFFFFFF):
                    return False
                pos += 12 + length
            with Image.open(io.BytesIO(data)) as img:
                if img.format != "PNG":
                    return False
                img.load()
            return True
        except Exception:
            return False


class ZIPValidator(BaseValidator):
    file_type = "zip"
    header_sig = ZIP_LFH
    footer_sig = ZIP_EOCD

    def trim_footer(self, data: bytes, footer_off: int, last_blk_start: int) -> bytes:
        pos = last_blk_start + footer_off
        if pos + 22 <= len(data):
            clen = struct.unpack_from("<H", data, pos + 20)[0]
            if pos + 22 + clen <= len(data):
                return data[: pos + 22 + clen]
        return data[: pos + 22]

    def fast_check(self, data: bytes) -> bool:
        if len(data) < 30 or not data.startswith(ZIP_LFH):
            return False
        eocd_pos = data.rfind(ZIP_EOCD)
        if eocd_pos < 0 or eocd_pos + 22 > len(data):
            return False
        cd_size, cd_off = struct.unpack_from("<II", data, eocd_pos + 12)
        return (cd_off + cd_size) == eocd_pos

    def full_validate(self, data: bytes) -> bool:
        try:
            with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
                return bool(zf.namelist()) and (zf.testzip() is None)
        except Exception:
            return False


VALIDATORS: Dict[str, BaseValidator] = {
    "jpg": JPEGValidator(),
    "png": PNGValidator(),
    "zip": ZIPValidator(),
}


class CarvingEngine:
    """Unified file carving engine supporting Contiguous, BGC, and Heuristic-OOBGC."""

    def __init__(self, raw_bytes: bytes, block_size: int = 4096):
        self.raw = raw_bytes
        self.block_size = block_size
        self.num_blocks = (len(raw_bytes) + block_size - 1) // block_size

    def _blk(self, idx: int) -> bytes:
        s = idx * self.block_size
        return self.raw[s : s + self.block_size]

    def _rng(self, s: int, e: int) -> bytes:
        return self.raw[s * self.block_size : (e + 1) * self.block_size]

    def _find_headers(self, sig: bytes) -> List[int]:
        return [b for b in range(self.num_blocks) if self._blk(b).startswith(sig)]

    def _find_footers(self, sig: bytes) -> List[Tuple[int, int]]:
        hits = []
        for b in range(self.num_blocks):
            blk = self._blk(b)
            pos = 0
            while True:
                idx = blk.find(sig, pos)
                if idx == -1:
                    break
                hits.append((b, idx))
                pos = idx + 1
        return hits

    def _is_zero_like_block(self, b: int) -> bool:
        blk = self._blk(b)
        return blk == b"\x00" * len(blk)

    def _prefix_bound(self, s1: int, ftype: str, used: Set[int], hdrs: Set[int], max_len: int) -> int:
        end = min(self.num_blocks - 1, s1 + max_len - 1)
        for b in range(s1 + 1, end + 1):
            if b in used or b in hdrs or self._is_zero_like_block(b):
                end = b - 1
                break
        if ftype == "jpg":
            buf = self._rng(s1, end)
            sos = JPEGValidator.find_sos_offset(buf)
            if sos is None:
                return s1
            i, n = sos, len(buf)
            while i < n - 1:
                idx = buf.find(b"\xff", i)
                if idx == -1 or idx >= n - 1:
                    break
                nxt = buf[idx + 1]
                if nxt == 0x00 or (0xD0 <= nxt <= 0xD7):
                    i = idx + 2
                    continue
                return max(s1, s1 + (idx // self.block_size) - 1)
        elif ftype == "png":
            buf = self._rng(s1, end)
            pos, n = 8, len(buf)
            while pos + 12 <= n:
                length = struct.unpack_from(">I", buf, pos)[0]
                if pos + 12 + length > n:
                    break
                body = buf[pos + 4 : pos + 8 + length]
                if struct.unpack_from(">I", buf, pos + 8 + length)[0] != (zlib.crc32(body) & 0xFFFFFFFF):
                    return min(end, max(s1, s1 + ((pos + 8 + length) // self.block_size)))
                pos += 12 + length
        return end

    def _suffix_bound(self, e2: int, f_off: int, ftype: str, used: Set[int], hdrs: Set[int], max_len: int) -> int:
        start = max(0, e2 - max_len + 1)
        for b in range(e2 - 1, start - 1, -1):
            if b in used or b in hdrs or self._is_zero_like_block(b):
                start = b + 1
                break
        if ftype == "jpg":
            buf = self._rng(start, e2)
            eoi = (e2 - start) * self.block_size + f_off
            for idx in range(eoi - 2, -1, -1):
                if buf[idx] == 0xFF:
                    nxt = buf[idx + 1]
                    if nxt == 0x00 or (0xD0 <= nxt <= 0xD7):
                        continue
                    return min(e2, start + (idx // self.block_size) + 1)
        return start

    def carve(
        self,
        mode: str = "heuristic-oobgc",
        file_types: Tuple[str, ...] = ("jpg", "png", "zip"),
        max_file_blocks: int = 64,
        max_gap_blocks: int = 40,
        max_reverse_dist: int = 64,
        output_dir: Optional[Path] = None,
        strict_jpeg: bool = True,
    ) -> CarvingSummary:
        """
        Run carving in mode:
          - 'header-footer'   : Contiguous baseline
          - 'bgc'             : Standard in-order Bi-fragmentation Gap Carving
          - 'naive-oobgc'     : Unpruned Out-of-Order BGC (ablation baseline)
          - 'heuristic-oobgc' : Full proposed structural-pruned Out-of-Order BGC
        If strict_jpeg=False, bypasses Exact Huffman MCU check (uses permissive libjpeg/Pillow only)
        to demonstrate false-positive rates in validator ablation studies.
        """
        t0 = time.perf_counter()
        if output_dir:
            output_dir.mkdir(parents=True, exist_ok=True)

        cands = fast_rej = full_val = 0
        used: Set[int] = set()
        artifacts: List[CarvedArtifact] = []
        use_pruning = (mode == "heuristic-oobgc")
        all_hdrs = {b for b in range(self.num_blocks) if any(self._blk(b).startswith(s) for s in FOREIGN_HEADERS)} if use_pruning else set()

        def _validate_candidate(val: BaseValidator, ftype: str, cand: bytes) -> Tuple[bool, bool]:
            """Returns (passed_fast, passed_full)."""
            if ftype == "jpg" and not strict_jpeg:
                # Permissive baseline: check header/footer only, then Pillow decode
                if not (cand.startswith(JPEG_SOI) and cand.endswith(JPEG_EOI)):
                    return False, False
                try:
                    with Image.open(io.BytesIO(cand)) as im:
                        im.load()
                    return True, True
                except Exception:
                    return True, False
            if not val.fast_check(cand):
                return False, False
            return True, val.full_validate(cand)

        def record(ftype: str, data: bytes, frags: List[Tuple[int, int]], gap: int, order: str):
            idx = len(artifacts) + 1
            aid = f"CARV-{idx:03d}"
            h = hashlib.sha256(data).hexdigest()
            saved = None
            if output_dir:
                p = output_dir / f"{aid}_{order}.{ftype}"
                p.write_bytes(data)
                saved = str(p)
            artifacts.append(CarvedArtifact(aid, ftype, len(data), h, frags, gap, order, mode, saved))

        for ftype in file_types:
            val = VALIDATORS[ftype]
            headers = self._find_headers(val.header_sig)
            footers = self._find_footers(val.footer_sig)
            unmatched: List[int] = []

            # Phase 1: Contiguous
            for s1 in headers:
                if s1 in used:
                    continue
                found = False
                for e2, f_off in footers:
                    if e2 < s1 or e2 in used or (e2 - s1 + 1) > max_file_blocks:
                        continue
                    if use_pruning and any(b in used or b in all_hdrs for b in range(s1 + 1, e2 + 1)):
                        break
                    cands += 1
                    cand = val.trim_footer(self._rng(s1, e2), f_off, (e2 - s1) * self.block_size)
                    ok_fast, ok_full = _validate_candidate(val, ftype, cand)
                    if not ok_fast:
                        fast_rej += 1
                        continue
                    full_val += 1
                    if ok_full:
                        record(ftype, cand, [(s1, e2)], 0, "contiguous")
                        used.update(range(s1, e2 + 1))
                        found = True
                        break
                if not found:
                    unmatched.append(s1)

            if mode == "header-footer":
                continue

            # Phase 2: In-Order Bi-Fragmentation
            still_unmatched: List[int] = []
            for s1 in unmatched:
                if s1 in used:
                    continue
                e1_max = self._prefix_bound(s1, ftype, used, all_hdrs, max_file_blocks - 1) if use_pruning else min(self.num_blocks - 1, s1 + max_file_blocks - 2)
                found = False
                for e2, f_off in footers:
                    if found or e2 in used or not (s1 < e2 <= s1 + max_file_blocks + max_gap_blocks - 1):
                        continue
                    s2_min = self._suffix_bound(e2, f_off, ftype, used, all_hdrs, max_file_blocks - 1) if use_pruning else s1 + 2
                    e1_iter = range(min(e1_max, e2 - 2), s1 - 1, -1) if use_pruning else range(s1, min(e1_max, e2 - 2) + 1)
                    for e1 in e1_iter:
                        if found:
                            break
                        if any(b in used for b in range(s1, e1 + 1)):
                            continue
                        for s2 in range(max(s2_min, e1 + 2), e2 + 1):
                            g = s2 - e1 - 1
                            if g < 1 or g > max_gap_blocks or (e1 - s1 + 1) + (e2 - s2 + 1) > max_file_blocks:
                                continue
                            if any(b in used for b in range(s2, e2 + 1)):
                                continue
                            cands += 1
                            p1, p2 = self._rng(s1, e1), self._rng(s2, e2)
                            cand = val.trim_footer(p1 + p2, f_off, len(p1) + (e2 - s2) * self.block_size)
                            ok_fast, ok_full = _validate_candidate(val, ftype, cand)
                            if not ok_fast:
                                fast_rej += 1
                                continue
                            full_val += 1
                            if ok_full:
                                record(ftype, cand, [(s1, e1), (s2, e2)], g, "in-order")
                                used.update(range(s1, e1 + 1))
                                used.update(range(s2, e2 + 1))
                                found = True
                                break
                if not found:
                    still_unmatched.append(s1)

            if mode == "bgc":
                continue

            # Phase 3: Out-of-Order Bi-Fragmentation (e2 < s1)
            for s1 in still_unmatched:
                if s1 in used:
                    continue
                e1_max = self._prefix_bound(s1, ftype, used, all_hdrs, max_file_blocks - 1) if use_pruning else min(self.num_blocks - 1, s1 + max_file_blocks - 2)
                found = False
                rev_footers = sorted(
                    [(e2, f_off) for (e2, f_off) in footers if e2 not in used and e2 < s1 and (s1 - e2) <= max_reverse_dist],
                    key=lambda x: s1 - x[0],
                )
                for e2, f_off in rev_footers:
                    if found:
                        break
                    s2_min = self._suffix_bound(e2, f_off, ftype, used, all_hdrs, max_file_blocks - 1) if use_pruning else max(0, e2 - max_file_blocks + 2)
                    e1_iter = range(e1_max, s1 - 1, -1) if use_pruning else range(s1, e1_max + 1)
                    for e1 in e1_iter:
                        if found:
                            break
                        if any(b in used for b in range(s1, e1 + 1)):
                            continue
                        for s2 in range(s2_min, e2 + 1):
                            if (e1 - s1 + 1) + (e2 - s2 + 1) > max_file_blocks:
                                continue
                            if any(b in used for b in range(s2, e2 + 1)):
                                continue
                            cands += 1
                            p1, p2 = self._rng(s1, e1), self._rng(s2, e2)
                            cand = val.trim_footer(p1 + p2, f_off, len(p1) + (e2 - s2) * self.block_size)
                            ok_fast, ok_full = _validate_candidate(val, ftype, cand)
                            if not ok_fast:
                                fast_rej += 1
                                continue
                            full_val += 1
                            if ok_full:
                                record(ftype, cand, [(s1, e1), (s2, e2)], s1 - e2 - 1, "out-of-order")
                                used.update(range(s1, e1 + 1))
                                used.update(range(s2, e2 + 1))
                                found = True
                                break

        return CarvingSummary(
            algorithm=mode,
            block_size=self.block_size,
            total_blocks=self.num_blocks,
            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            candidates_tested=cands,
            fast_rejected=fast_rej,
            full_validations=full_val,
            artifacts=artifacts,
        )


# =============================================================================
# Orphaned JPEG Fragment Header Reconstructor (Lecture: Carving Orphaned JPEG)
# =============================================================================

def reconstruct_orphaned_jpeg(
    fragment_bytes: bytes,
    width: int = 256,
    height: int = 256,
    quality: int = 85,
    subsampling: int = 0,
) -> Dict:
    """
    Reconstruct a viewable Baseline JPEG from a header-less orphaned JPEG entropy
    fragment by synthesizing standard ITU-T T.81 DQT + SOF0 + DHT + SOS headers
    matching the given dimensions and chroma subsampling (0=4:4:4 YCbCr, 2=4:2:0 YYCbCr).
    """
    # 1. Strip any leading/trailing illegal markers and ensure EOI termination
    clean = bytearray()
    i, n = 0, len(fragment_bytes)
    while i < n:
        b = fragment_bytes[i]
        if b == 0xFF:
            if i + 1 < n and fragment_bytes[i + 1] == 0x00:
                clean.extend(b"\xff\x00")
                i += 2
                continue
            elif i + 1 < n and fragment_bytes[i + 1] == 0xD9:
                break
            else:
                # Escape lone/invalid 0xFF inside orphaned fragment
                clean.extend(b"\xff\x00")
                i += 1
                continue
        clean.append(b)
        i += 1

    # 2. Generate a clean standard Baseline JPEG template of (width, height) using Pillow
    #    to obtain exact ITU-T T.81 standard DQT, SOF0, DHT, and SOS header segments.
    tpl_buf = io.BytesIO()
    Image.new("RGB", (width, height), (128, 128, 128)).save(
        tpl_buf, format="JPEG", quality=quality, subsampling=subsampling
    )
    tpl = tpl_buf.getvalue()
    sos_end = JPEGValidator.find_sos_offset(tpl)
    if sos_end is None:
        raise RuntimeError("Failed to synthesize standard Baseline JPEG header.")

    rebuilt = tpl[:sos_end] + bytes(clean) + b"\xff\xd9"

    # 3. Decode permissively (orphaned fragments are truncated by nature)
    prev = ImageFile.LOAD_TRUNCATED_IMAGES
    ImageFile.LOAD_TRUNCATED_IMAGES = True
    try:
        with Image.open(io.BytesIO(rebuilt)) as img:
            rgb = img.convert("RGB")
            rgb.load()
            out_png = io.BytesIO()
            rgb.save(out_png, format="PNG")
            png_bytes = out_png.getvalue()
    finally:
        ImageFile.LOAD_TRUNCATED_IMAGES = prev

    return {
        "input_fragment_bytes": len(fragment_bytes),
        "synthesized_header_bytes": sos_end,
        "reconstructed_jpeg_bytes": len(rebuilt),
        "width": width,
        "height": height,
        "subsampling": "4:4:4 (YCbCr)" if subsampling == 0 else "4:2:0 (YYCbCr)",
        "rebuilt_jpeg": rebuilt,
        "preview_png": png_bytes,
        "sha256": hashlib.sha256(rebuilt).hexdigest(),
    }


def estimate_orphaned_jpeg_geometry(
    fragment_bytes: bytes,
    candidate_widths: Tuple[int, ...] = (128, 160, 192, 224, 256, 320, 384, 512),
    height: int = 256,
    quality: int = 86,
    subsampling: int = 0,
) -> Dict:
    """
    Automatic Image Width Estimation for header-less Orphaned JPEG fragments
    (Course Lecture: FileCarving.pptx S18 & Carving Orphaned JPEG S26-29).

    Evaluates inter-MCU-row spatial coherence across candidate widths W:
      D(W) = mean_{k, x} |I(8k, x) - I(8k - 1, x)| / (std(I_active) + eps)
    When W != W_true, MCU rows wrap prematurely or late, causing diagonal striping
    and high cross-MCU-row discontinuity D(W). At W == W_true, adjacent MCU rows
    align spatially, minimizing D(W).
    """
    import numpy as np

    scores: List[Dict] = []
    best_w = candidate_widths[0]
    best_score = float("inf")
    best_res: Optional[Dict] = None

    for w in candidate_widths:
        res = reconstruct_orphaned_jpeg(
            fragment_bytes, width=w, height=height, quality=quality, subsampling=subsampling
        )
        arr = np.asarray(Image.open(io.BytesIO(res["preview_png"])).convert("RGB"), dtype=np.float32)
        # Exclude flat-gray padded bottom rows where row variance < 2.0
        row_std = arr.std(axis=(1, 2))
        valid_rows = int(np.sum(row_std > 2.0))
        # Use active decoded region (at least 24 rows)
        h_act = max(24, min(arr.shape[0], (valid_rows // 8) * 8))
        act = arr[:h_act]
        # Measure boundary discontinuity across 8-pixel MCU row seams relative to interior smoothness
        mcu_seams = np.mean(np.abs(act[8::8] - act[7:-1:8])) if h_act >= 16 else 999.0
        interior = np.mean(np.abs(act[1:] - act[:-1])) + 1e-4
        norm_discontinuity = float(mcu_seams / interior)
        scores.append({
            "width": w,
            "active_rows": h_act,
            "mcu_seam_mad": round(float(mcu_seams), 3),
            "norm_discontinuity": round(norm_discontinuity, 4),
        })
        if norm_discontinuity < best_score:
            best_score = norm_discontinuity
            best_w = w
            best_res = res

    assert best_res is not None
    return {
        "estimated_width": best_w,
        "best_norm_discontinuity": round(best_score, 4),
        "candidates": scores,
        "best_reconstruction": best_res,
    }
