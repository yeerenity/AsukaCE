"""Disk-backed, high-speed Cheat Engine-style memory scanner."""

from __future__ import annotations

import array
import json
import math
import os
from pathlib import Path
import re
import struct
import time
from typing import Any, Optional

from .process import MemoryErrorEx, MemoryRegion, ProcessHandle
from .types import (
    ALL_NUMERIC_TYPES,
    VALUE_TYPES,
    bytes_to_ascii_preview,
    compile_aob_pattern,
    decode_value,
    decode_value_raw,
    encode_value,
    fmt_addr,
    format_value_delta,
    get_type_spec,
    normalize_type,
    parse_int_auto,
    parse_number,
)

CHUNK_SIZE = 4 * 1024 * 1024  # 4 MiB streaming read chunks
COALESCE_GAP = 4096  # Merge nearby candidate reads within 4 KiB
COALESCE_MAX_SPAN = 256 * 1024  # Cap single coalesced ReadProcessMemory call at 256 KiB

ALL_NUM_ID_TO_TYPE = {idx: t for idx, t in enumerate(ALL_NUMERIC_TYPES)}
ALL_NUM_TYPE_TO_ID = {t: idx for idx, t in enumerate(ALL_NUMERIC_TYPES)}
ALL_NUM_REC = struct.Struct("<QB8s")
ALL_NUM_REC_SIZE = ALL_NUM_REC.size  # 17 bytes


def _safe_session_name(session_id: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_.-]+", "_", (session_id or "default").strip())
    return cleaned or "default"


def _compare_numeric(
    prev_val: int | float,
    curr_val: int | float,
    mode: str,
    target: Optional[int | float],
    target_max: Optional[int | float],
    epsilon: float,
    is_float: bool,
) -> bool:
    if is_float and (not math.isfinite(curr_val) or not math.isfinite(prev_val)):
        return False

    if mode == "exact":
        assert target is not None
        if is_float:
            return abs(curr_val - target) <= epsilon
        return curr_val == target
    if mode == "approx":
        assert target is not None
        tol = epsilon if epsilon > 0 else 0.5
        return abs(curr_val - target) <= tol
    if mode == "not_equal":
        assert target is not None
        if is_float:
            return abs(curr_val - target) > epsilon
        return curr_val != target
    if mode == "range":
        assert target is not None and target_max is not None
        lo, hi = (target, target_max) if target <= target_max else (target_max, target)
        return lo <= curr_val <= hi
    if mode == "greater_than":
        assert target is not None
        return curr_val > target
    if mode == "less_than":
        assert target is not None
        return curr_val < target
    if mode == "changed":
        if is_float:
            return abs(curr_val - prev_val) > epsilon
        return curr_val != prev_val
    if mode == "unchanged":
        if is_float:
            return abs(curr_val - prev_val) <= epsilon
        return curr_val == prev_val
    if mode == "increased":
        return curr_val > prev_val + (epsilon if is_float else 0)
    if mode == "decreased":
        return curr_val < prev_val - (epsilon if is_float else 0)
    if mode == "increased_by":
        assert target is not None
        diff = curr_val - prev_val
        return abs(diff - target) <= epsilon if is_float else diff == target
    if mode == "decreased_by":
        assert target is not None
        diff = prev_val - curr_val
        return abs(diff - target) <= epsilon if is_float else diff == target
    raise ValueError(f"Unsupported scan mode: '{mode}'")


def _numeric_array_code(value_type: str) -> str:
    return {
        "int8": "b",
        "uint8": "B",
        "int16": "h",
        "uint16": "H",
        "int32": "i",
        "uint32": "I",
        "int64": "q",
        "uint64": "Q",
        "float": "f",
        "double": "d",
    }[value_type]


class ScanStore:
    """Manages disk-backed scan sessions so results persist across calls."""

    def __init__(self, data_dir: Path):
        self.sessions_dir = Path(data_dir) / "sessions"
        self.sessions_dir.mkdir(parents=True, exist_ok=True)

    def _paths(self, session_id: str) -> dict[str, Path]:
        s = _safe_session_name(session_id)
        return {
            "meta": self.sessions_dir / f"{s}.meta.json",
            "bin": self.sessions_dir / f"{s}.scan.bin",
            "undo_meta": self.sessions_dir / f"{s}.undo.meta.json",
            "undo_bin": self.sessions_dir / f"{s}.undo.bin",
            "snap": self.sessions_dir / f"{s}.snap.bin",
        }

    def list_sessions(self) -> list[dict[str, object]]:
        out: list[dict[str, object]] = []
        for p in sorted(self.sessions_dir.glob("*.meta.json")):
            if p.name.endswith(".undo.meta.json"):
                continue
            try:
                meta = json.loads(p.read_text(encoding="utf-8"))
                out.append(
                    {
                        "session_id": meta.get("session_id"),
                        "pid": meta.get("pid"),
                        "process_name": meta.get("process_name"),
                        "value_type": meta.get("value_type"),
                        "stage": meta.get("stage"),
                        "count": meta.get("count"),
                        "scan_num": meta.get("scan_num"),
                        "updated_at": meta.get("updated_at"),
                    }
                )
            except Exception:
                continue
        return out

    def load_meta(self, session_id: str = "default") -> dict[str, Any]:
        p = self._paths(session_id)["meta"]
        if not p.exists():
            raise MemoryErrorEx(
                f"Scan session '{session_id}' not found. Run first_scan first."
            )
        return json.loads(p.read_text(encoding="utf-8"))

    def _save_undo(self, session_id: str) -> None:
        paths = self._paths(session_id)
        if paths["meta"].exists():
            paths["undo_meta"].write_bytes(paths["meta"].read_bytes())
        if paths["bin"].exists():
            # Replace undo_bin cleanly
            if paths["undo_bin"].exists():
                paths["undo_bin"].unlink()
            paths["bin"].replace(paths["undo_bin"])

    def _write_meta(self, session_id: str, meta: dict[str, Any]) -> None:
        paths = self._paths(session_id)
        meta["updated_at"] = round(time.time(), 3)
        tmp = paths["meta"].with_suffix(".tmp")
        tmp.write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")
        tmp.replace(paths["meta"])

    def clear_session(self, session_id: str = "default") -> dict[str, object]:
        paths = self._paths(session_id)
        removed = 0
        for p in paths.values():
            if p.exists():
                p.unlink()
                removed += 1
        return {"ok": True, "session_id": _safe_session_name(session_id), "files_removed": removed}

    def read_candidates_slice(
        self, session_id: str, offset: int = 0, limit: int = 50
    ) -> tuple[dict[str, Any], list[tuple[int, str, bytes]]]:
        """Return (meta, [(addr, value_type, prev_bytes), ...])."""
        meta = self.load_meta(session_id)
        if meta.get("stage") == "snapshot":
            return meta, []
        paths = self._paths(session_id)
        if not paths["bin"].exists():
            return meta, []

        total = int(meta.get("count", 0))
        if offset >= total or limit <= 0:
            return meta, []

        vtype = str(meta["value_type"])
        count = min(limit, total - offset)
        out: list[tuple[int, str, bytes]] = []

        with open(paths["bin"], "rb") as f:
            if vtype == "all_numeric":
                f.seek(offset * ALL_NUM_REC_SIZE)
                blob = f.read(count * ALL_NUM_REC_SIZE)
                for addr, tid, raw8 in ALL_NUM_REC.iter_unpack(blob):
                    tname = ALL_NUM_ID_TO_TYPE[tid]
                    spec = VALUE_TYPES[tname]
                    out.append((addr, tname, raw8[: spec.size]))
            else:
                elem_size = int(meta["elem_size"])
                rec_size = 8 + elem_size
                f.seek(offset * rec_size)
                blob = f.read(count * rec_size)
                rec = struct.Struct(f"<Q{elem_size}s")
                for addr, raw in rec.iter_unpack(blob):
                    out.append((addr, vtype, raw))
        return meta, out

    def _enrich_preview(
        self,
        proc: ProcessHandle,
        meta: dict[str, Any],
        preview_limit: int = 20,
    ) -> list[dict[str, object]]:
        if preview_limit <= 0 or meta.get("stage") == "snapshot":
            return []
        _, entries = self.read_candidates_slice(meta["session_id"], 0, preview_limit)
        out: list[dict[str, object]] = []
        for addr, vtype, prev_raw in entries:
            prev_val = decode_value(prev_raw, vtype)
            curr_raw = proc.read_bytes_safe(addr, len(prev_raw))
            curr_val = decode_value(curr_raw, vtype) if curr_raw is not None else None
            row: dict[str, object] = {
                "address": fmt_addr(addr, proc.ptr_size),
                "symbol": proc.symbolize(addr),
                "type": vtype,
                "prev": prev_val,
                "value": curr_val,
                "delta": format_value_delta(prev_val, curr_val, vtype),
            }
            if vtype == "aob" and curr_raw is not None:
                row["ascii"] = bytes_to_ascii_preview(curr_raw, 24)
            out.append(row)
        return out

    def first_scan(
        self,
        proc: ProcessHandle,
        value_type: str = "int32",
        mode: str = "exact",
        value: Any = None,
        value_max: Any = None,
        epsilon: float = 0.01,
        alignment: int = 0,
        writable_only: Optional[bool] = None,
        include_image: bool = True,
        include_private: bool = True,
        include_mapped: bool = True,
        module_filter: str = "",
        start_addr: Optional[str | int] = None,
        end_addr: Optional[str | int] = None,
        case_sensitive: bool = False,
        max_results: int = 2_000_000,
        max_snapshot_mb: int = 512,
        session_id: str = "default",
        preview_limit: int = 20,
    ) -> dict[str, object]:
        t0 = time.perf_counter()
        sid = _safe_session_name(session_id)
        norm_type = normalize_type(value_type)
        mode_norm = (mode or "exact").strip().lower()

        if norm_type == "aob":
            if value is None:
                raise ValueError("AoB scan requires pattern string in 'value'")
            mode_norm = "exact"
        if writable_only is None:
            writable_only = norm_type not in ("aob", "string_ascii", "string_utf8", "string_utf16")

        addr_lo = parse_int_auto(start_addr) if start_addr not in (None, "") else 0
        addr_hi = parse_int_auto(end_addr) if end_addr not in (None, "") else (1 << 64)

        regions = proc.list_regions(
            writable_only=writable_only,
            include_image=include_image,
            include_private=include_private,
            include_mapped=include_mapped,
            module_filter=module_filter,
        )
        # Clip regions to optional [start_addr, end_addr)
        clipped: list[MemoryRegion] = []
        for r in regions:
            lo = max(r.base, addr_lo)
            hi = min(r.end, addr_hi)
            if hi > lo:
                clipped.append(MemoryRegion(lo, hi - lo, r.protect, r.mtype, r.alloc_base, r.state))

        paths = self._paths(sid)
        for key in ("undo_meta", "undo_bin", "snap", "bin"):
            if paths[key].exists():
                paths[key].unlink()

        bytes_scanned = 0

        # Unknown initial value snapshot mode
        if mode_norm == "unknown_initial":
            if norm_type in ("aob", "string_ascii", "string_utf8", "string_utf16"):
                raise ValueError("unknown_initial only supports numeric types or all_numeric")
            max_bytes = max(1, max_snapshot_mb) * 1024 * 1024
            snap_regions: list[dict[str, object]] = []
            offset_cursor = 0
            truncated_snap = False
            with open(paths["snap"], "wb") as sf:
                for r in clipped:
                    if offset_cursor >= max_bytes:
                        truncated_snap = True
                        break
                    pos = r.base
                    end = r.end
                    while pos < end and offset_cursor < max_bytes:
                        sz = min(CHUNK_SIZE, end - pos, max_bytes - offset_cursor)
                        data = proc.read_bytes(pos, sz, allow_partial=True)
                        if data:
                            sf.write(data)
                            snap_regions.append(
                                {
                                    "base": pos,
                                    "size": len(data),
                                    "offset": offset_cursor,
                                    "protect": r.protect,
                                    "mtype": r.mtype,
                                }
                            )
                            offset_cursor += len(data)
                            bytes_scanned += len(data)
                        pos += sz

            meta: dict[str, Any] = {
                "session_id": sid,
                "pid": proc.pid,
                "process_name": proc.name,
                "ptr_size": proc.ptr_size,
                "value_type": norm_type,
                "stage": "snapshot",
                "scan_num": 1,
                "last_mode": "unknown_initial",
                "alignment": alignment or (4 if norm_type == "all_numeric" else VALUE_TYPES[norm_type].default_align),
                "elem_size": 0 if norm_type == "all_numeric" else VALUE_TYPES[norm_type].size,
                "count": 0,
                "bytes_scanned": bytes_scanned,
                "regions_count": len(snap_regions),
                "snapshot_regions": snap_regions,
                "truncated_snapshot": truncated_snap,
            }
            self._write_meta(sid, meta)
            return {
                "ok": True,
                "session_id": sid,
                "pid": proc.pid,
                "stage": "snapshot",
                "value_type": norm_type,
                "mode": "unknown_initial",
                "snapshot_bytes": bytes_scanned,
                "snapshot_mb": round(bytes_scanned / (1024 * 1024), 2),
                "regions_captured": len(snap_regions),
                "truncated_snapshot": truncated_snap,
                "elapsed_ms": round((time.perf_counter() - t0) * 1000, 1),
                "hint": "Perform an action in the target process, then call next_scan with changed/unchanged/increased/decreased/exact.",
            }

        # Standard first scan producing candidate file
        if value is None:
            raise ValueError(f"Mode '{mode_norm}' requires 'value'")

        capped = False
        match_count = 0

        if norm_type == "all_numeric":
            if mode_norm not in ("exact", "approx", "range"):
                raise ValueError("all_numeric first_scan supports 'exact', 'approx', or 'range'")
            align = alignment if alignment > 0 else 4
            targets_map: dict[str, tuple[Any, Any, bool, bytes | None]] = {}
            for tname in ALL_NUMERIC_TYPES:
                spec = VALUE_TYPES[tname]
                try:
                    tval = parse_number(value, spec)
                    tmax = parse_number(value_max, spec) if (mode_norm == "range" and value_max is not None) else None
                    # Avoid int overflow packing
                    exact_b = encode_value(tval, tname) if mode_norm == "exact" and not spec.is_float else None
                    if mode_norm == "exact" and spec.is_float:
                        exact_b = None  # float compared via epsilon
                    targets_map[tname] = (tval, tmax, spec.is_float, exact_b)
                except (ValueError, struct.error):
                    continue

            with open(paths["bin"], "wb") as bf:
                write_buf = bytearray()
                for r in clipped:
                    if match_count >= max_results:
                        capped = True
                        break
                    pos = r.base
                    end = r.end
                    while pos < end and match_count < max_results:
                        read_sz = min(CHUNK_SIZE, end - pos)
                        # Small overlap so 8-byte values crossing chunk edge aren't missed
                        ext_sz = min(read_sz + 7, end - pos)
                        data = proc.read_bytes(pos, ext_sz, allow_partial=True)
                        if not data:
                            pos += read_sz
                            continue
                        bytes_scanned += min(len(data), read_sz)
                        limit_off = min(read_sz, len(data))

                        # Fast exact byte search for integers
                        for tname, (tval, tmax, is_flt, exact_b) in targets_map.items():
                            spec = VALUE_TYPES[tname]
                            tid = ALL_NUM_TYPE_TO_ID[tname]
                            if exact_b is not None:
                                start_idx = 0
                                while True:
                                    idx = data.find(exact_b, start_idx)
                                    if idx == -1 or idx >= limit_off:
                                        break
                                    if (pos + idx) % align == 0:
                                        raw8 = exact_b.ljust(8, b"\x00")
                                        write_buf += ALL_NUM_REC.pack(pos + idx, tid, raw8)
                                        match_count += 1
                                        if match_count >= max_results:
                                            capped = True
                                            break
                                    start_idx = idx + 1
                                if capped:
                                    break
                            else:
                                # Aligned numeric sweep via struct/array
                                step = align
                                start_align = (step - (pos % step)) % step
                                sz = spec.size
                                fmt = spec.fmt
                                assert fmt is not None
                                unpack_from = struct.unpack_from
                                for off in range(start_align, limit_off, step):
                                    if off + sz > len(data):
                                        break
                                    v = unpack_from(fmt, data, off)[0]
                                    if _compare_numeric(v, v, mode_norm, tval, tmax, epsilon, is_flt):
                                        raw8 = data[off : off + sz].ljust(8, b"\x00")
                                        write_buf += ALL_NUM_REC.pack(pos + off, tid, raw8)
                                        match_count += 1
                                        if match_count >= max_results:
                                            capped = True
                                            break
                                if capped:
                                    break

                        if len(write_buf) >= 262144:
                            bf.write(write_buf)
                            write_buf.clear()
                        pos += read_sz
                if write_buf:
                    bf.write(write_buf)

            elem_size = 8

        elif norm_type == "aob":
            regex, pat_len, exact_b = compile_aob_pattern(str(value))
            elem_size = pat_len
            align = alignment if alignment > 0 else 1
            rec = struct.Struct(f"<Q{elem_size}s")
            with open(paths["bin"], "wb") as bf:
                write_buf = bytearray()
                overlap = max(0, pat_len - 1)
                for r in clipped:
                    if match_count >= max_results:
                        capped = True
                        break
                    pos = r.base
                    end = r.end
                    while pos < end and match_count < max_results:
                        read_sz = min(CHUNK_SIZE, end - pos)
                        ext_sz = min(read_sz + overlap, end - pos)
                        data = proc.read_bytes(pos, ext_sz, allow_partial=True)
                        if not data:
                            pos += read_sz
                            continue
                        bytes_scanned += min(len(data), read_sz)
                        if exact_b is not None:
                            sidx = 0
                            while True:
                                idx = data.find(exact_b, sidx)
                                if idx == -1 or idx >= read_sz:
                                    break
                                if (pos + idx) % align == 0:
                                    write_buf += rec.pack(pos + idx, data[idx : idx + pat_len])
                                    match_count += 1
                                    if match_count >= max_results:
                                        capped = True
                                        break
                                sidx = idx + 1
                        else:
                            for m in regex.finditer(data):
                                idx = m.start()
                                if idx >= read_sz:
                                    break
                                if (pos + idx) % align == 0:
                                    write_buf += rec.pack(pos + idx, data[idx : idx + pat_len])
                                    match_count += 1
                                    if match_count >= max_results:
                                        capped = True
                                        break
                        if len(write_buf) >= 262144:
                            bf.write(write_buf)
                            write_buf.clear()
                        pos += read_sz
                if write_buf:
                    bf.write(write_buf)

        elif VALUE_TYPES[norm_type].is_string:
            encoded = encode_value(value, norm_type)
            if not encoded:
                raise ValueError("Search string must not be empty")
            elem_size = len(encoded)
            align = alignment if alignment > 0 else VALUE_TYPES[norm_type].default_align
            rec = struct.Struct(f"<Q{elem_size}s")
            if case_sensitive:
                needle_re = None
            else:
                if norm_type == "string_utf16":
                    text_str = str(value)
                    parts: list[bytes] = []
                    for ch in text_str:
                        lo = ch.lower().encode("utf-16-le")
                        hi = ch.upper().encode("utf-16-le")
                        if lo == hi:
                            parts.append(re.escape(lo))
                        else:
                            parts.append(b"(?:" + re.escape(lo) + b"|" + re.escape(hi) + b")")
                    needle_re = re.compile(b"".join(parts), re.DOTALL)
                else:
                    needle_re = re.compile(re.escape(encoded), re.IGNORECASE | re.DOTALL)

            with open(paths["bin"], "wb") as bf:
                write_buf = bytearray()
                overlap = max(0, elem_size - 1)
                for r in clipped:
                    if match_count >= max_results:
                        capped = True
                        break
                    pos = r.base
                    end = r.end
                    while pos < end and match_count < max_results:
                        read_sz = min(CHUNK_SIZE, end - pos)
                        ext_sz = min(read_sz + overlap, end - pos)
                        data = proc.read_bytes(pos, ext_sz, allow_partial=True)
                        if not data:
                            pos += read_sz
                            continue
                        bytes_scanned += min(len(data), read_sz)
                        if needle_re is None:
                            sidx = 0
                            while True:
                                idx = data.find(encoded, sidx)
                                if idx == -1 or idx >= read_sz:
                                    break
                                if (pos + idx) % align == 0:
                                    write_buf += rec.pack(pos + idx, data[idx : idx + elem_size])
                                    match_count += 1
                                    if match_count >= max_results:
                                        capped = True
                                        break
                                sidx = idx + 1
                        else:
                            for m in needle_re.finditer(data):
                                idx = m.start()
                                if idx >= read_sz:
                                    break
                                if (pos + idx) % align == 0:
                                    write_buf += rec.pack(pos + idx, data[idx : idx + elem_size])
                                    match_count += 1
                                    if match_count >= max_results:
                                        capped = True
                                        break
                        if len(write_buf) >= 262144:
                            bf.write(write_buf)
                            write_buf.clear()
                        pos += read_sz
                if write_buf:
                    bf.write(write_buf)

        else:
            # Single numeric type or raw bytes
            spec = get_type_spec(norm_type)
            if spec.is_bytes:
                target_bytes = encode_value(value, norm_type)
                elem_size = len(target_bytes)
                align = alignment if alignment > 0 else 1
                rec = struct.Struct(f"<Q{elem_size}s")
                with open(paths["bin"], "wb") as bf:
                    write_buf = bytearray()
                    overlap = max(0, elem_size - 1)
                    for r in clipped:
                        if match_count >= max_results:
                            capped = True
                            break
                        pos = r.base
                        end = r.end
                        while pos < end and match_count < max_results:
                            read_sz = min(CHUNK_SIZE, end - pos)
                            ext_sz = min(read_sz + overlap, end - pos)
                            data = proc.read_bytes(pos, ext_sz, allow_partial=True)
                            if not data:
                                pos += read_sz
                                continue
                            bytes_scanned += min(len(data), read_sz)
                            sidx = 0
                            while True:
                                idx = data.find(target_bytes, sidx)
                                if idx == -1 or idx >= read_sz:
                                    break
                                if (pos + idx) % align == 0:
                                    write_buf += rec.pack(pos + idx, target_bytes)
                                    match_count += 1
                                    if match_count >= max_results:
                                        capped = True
                                        break
                                sidx = idx + 1
                            if len(write_buf) >= 262144:
                                bf.write(write_buf)
                                write_buf.clear()
                            pos += read_sz
                    if write_buf:
                        bf.write(write_buf)
            else:
                elem_size = spec.size
                align = alignment if alignment > 0 else spec.default_align
                tval = parse_number(value, spec)
                tmax = parse_number(value_max, spec) if (mode_norm == "range" and value_max is not None) else None
                assert spec.fmt is not None
                rec = struct.Struct(f"<Q{elem_size}s")
                fast_exact = mode_norm == "exact" and not spec.is_float
                exact_bytes = encode_value(tval, norm_type) if fast_exact else b""
                arr_code = _numeric_array_code(norm_type)

                with open(paths["bin"], "wb") as bf:
                    write_buf = bytearray()
                    overlap = max(0, elem_size - 1)
                    for r in clipped:
                        if match_count >= max_results:
                            capped = True
                            break
                        pos = r.base
                        end = r.end
                        while pos < end and match_count < max_results:
                            read_sz = min(CHUNK_SIZE, end - pos)
                            ext_sz = min(read_sz + overlap, end - pos)
                            data = proc.read_bytes(pos, ext_sz, allow_partial=True)
                            if not data:
                                pos += read_sz
                                continue
                            bytes_scanned += min(len(data), read_sz)
                            limit_off = min(read_sz, len(data))

                            if fast_exact:
                                sidx = 0
                                while True:
                                    idx = data.find(exact_bytes, sidx)
                                    if idx == -1 or idx >= limit_off:
                                        break
                                    if (pos + idx) % align == 0:
                                        write_buf += rec.pack(pos + idx, exact_bytes)
                                        match_count += 1
                                        if match_count >= max_results:
                                            capped = True
                                            break
                                    sidx = idx + 1
                            elif align == elem_size and (pos % elem_size == 0):
                                # C-speed typed array sweep for aligned regions
                                usable = (len(data) // elem_size) * elem_size
                                if usable > 0:
                                    vals = array.array(arr_code)
                                    vals.frombytes(data[:usable])
                                    max_idx = min(len(vals), (limit_off + elem_size - 1) // elem_size)
                                    for i in range(max_idx):
                                        v = vals[i]
                                        if _compare_numeric(v, v, mode_norm, tval, tmax, epsilon, spec.is_float):
                                            off = i * elem_size
                                            if off >= limit_off:
                                                break
                                            write_buf += rec.pack(pos + off, data[off : off + elem_size])
                                            match_count += 1
                                            if match_count >= max_results:
                                                capped = True
                                                break
                            else:
                                start_align = (align - (pos % align)) % align
                                unpack_from = struct.unpack_from
                                fmt = spec.fmt
                                for off in range(start_align, limit_off, align):
                                    if off + elem_size > len(data):
                                        break
                                    v = unpack_from(fmt, data, off)[0]
                                    if _compare_numeric(v, v, mode_norm, tval, tmax, epsilon, spec.is_float):
                                        write_buf += rec.pack(pos + off, data[off : off + elem_size])
                                        match_count += 1
                                        if match_count >= max_results:
                                            capped = True
                                            break

                            if len(write_buf) >= 262144:
                                bf.write(write_buf)
                                write_buf.clear()
                            pos += read_sz
                    if write_buf:
                        bf.write(write_buf)

        meta = {
            "session_id": sid,
            "pid": proc.pid,
            "process_name": proc.name,
            "ptr_size": proc.ptr_size,
            "value_type": norm_type,
            "stage": "candidates",
            "scan_num": 1,
            "last_mode": mode_norm,
            "alignment": align,
            "elem_size": elem_size,
            "count": match_count,
            "capped": capped,
            "bytes_scanned": bytes_scanned,
            "regions_scanned": len(clipped),
            "epsilon": epsilon,
        }
        self._write_meta(sid, meta)

        preview = self._enrich_preview(proc, meta, preview_limit)
        return {
            "ok": True,
            "session_id": sid,
            "pid": proc.pid,
            "process_name": proc.name,
            "value_type": norm_type,
            "mode": mode_norm,
            "scan_num": 1,
            "count": match_count,
            "capped": capped,
            "bytes_scanned_mb": round(bytes_scanned / (1024 * 1024), 2),
            "regions_scanned": len(clipped),
            "elapsed_ms": round((time.perf_counter() - t0) * 1000, 1),
            "results": preview,
            "truncated": match_count > len(preview),
        }

    def next_scan(
        self,
        proc: ProcessHandle,
        mode: str = "exact",
        value: Any = None,
        value_max: Any = None,
        epsilon: Optional[float] = None,
        max_results: int = 2_000_000,
        session_id: str = "default",
        preview_limit: int = 20,
    ) -> dict[str, object]:
        t0 = time.perf_counter()
        sid = _safe_session_name(session_id)
        meta = self.load_meta(sid)
        if int(meta["pid"]) != proc.pid:
            raise MemoryErrorEx(
                f"Scan session '{sid}' belongs to PID {meta['pid']}, but attached PID is {proc.pid}. "
                "Run first_scan for the new process."
            )

        norm_type = str(meta["value_type"])
        mode_norm = (mode or "exact").strip().lower()
        eps = float(epsilon if epsilon is not None else meta.get("epsilon", 0.01))
        needs_target = mode_norm in (
            "exact",
            "approx",
            "range",
            "increased_by",
            "decreased_by",
            "not_equal",
            "greater_than",
            "less_than",
        )
        if needs_target and value is None:
            raise ValueError(f"next_scan mode '{mode_norm}' requires 'value'")

        paths = self._paths(sid)
        self._save_undo(sid)
        prev_count = int(meta.get("count", 0))
        match_count = 0
        capped = False
        tmp_bin = paths["bin"].with_suffix(".tmp.bin")

        # Case 1: transitioning from unknown_initial snapshot -> candidate list
        if meta.get("stage") == "snapshot":
            align = int(meta.get("alignment", 4))
            snap_regions = list(meta.get("snapshot_regions", []))
            if norm_type == "all_numeric":
                # Narrow against int32 and float first for clean performance & coverage
                target_types = list(ALL_NUMERIC_TYPES)
                parsed_targets: dict[str, tuple[Any, Any, bool]] = {}
                for tname in target_types:
                    spec = VALUE_TYPES[tname]
                    tval = parse_number(value, spec) if needs_target else None
                    tmax = parse_number(value_max, spec) if (mode_norm == "range" and value_max is not None) else None
                    parsed_targets[tname] = (tval, tmax, spec.is_float)

                with open(paths["snap"], "rb") as sf, open(tmp_bin, "wb") as bf:
                    write_buf = bytearray()
                    for reg in snap_regions:
                        if match_count >= max_results:
                            capped = True
                            break
                        base = int(reg["base"])
                        size = int(reg["size"])
                        sf.seek(int(reg["offset"]))
                        old_data = sf.read(size)
                        new_data = proc.read_bytes_safe(base, size)
                        if new_data is None:
                            continue
                        start_align = (align - (base % align)) % align
                        unpack_from = struct.unpack_from
                        for off in range(start_align, size, align):
                            for tname in target_types:
                                spec = VALUE_TYPES[tname]
                                sz = spec.size
                                if off + sz > size:
                                    continue
                                if mode_norm == "changed" and old_data[off : off + sz] == new_data[off : off + sz]:
                                    continue
                                if mode_norm == "unchanged" and old_data[off : off + sz] != new_data[off : off + sz]:
                                    continue
                                assert spec.fmt is not None
                                ov = unpack_from(spec.fmt, old_data, off)[0]
                                nv = unpack_from(spec.fmt, new_data, off)[0]
                                tval, tmax, is_flt = parsed_targets[tname]
                                if _compare_numeric(ov, nv, mode_norm, tval, tmax, eps, is_flt):
                                    tid = ALL_NUM_TYPE_TO_ID[tname]
                                    write_buf += ALL_NUM_REC.pack(base + off, tid, new_data[off : off + sz].ljust(8, b"\x00"))
                                    match_count += 1
                                    if match_count >= max_results:
                                        capped = True
                                        break
                            if capped:
                                break
                        if len(write_buf) >= 262144:
                            bf.write(write_buf)
                            write_buf.clear()
                    if write_buf:
                        bf.write(write_buf)
                elem_size = 8
            else:
                spec = get_type_spec(norm_type)
                elem_size = spec.size
                tval = parse_number(value, spec) if needs_target else None
                tmax = parse_number(value_max, spec) if (mode_norm == "range" and value_max is not None) else None
                rec = struct.Struct(f"<Q{elem_size}s")
                arr_code = _numeric_array_code(norm_type)
                assert spec.fmt is not None

                with open(paths["snap"], "rb") as sf, open(tmp_bin, "wb") as bf:
                    write_buf = bytearray()
                    for reg in snap_regions:
                        if match_count >= max_results:
                            capped = True
                            break
                        base = int(reg["base"])
                        size = int(reg["size"])
                        sf.seek(int(reg["offset"]))
                        old_data = sf.read(size)
                        new_data = proc.read_bytes_safe(base, size)
                        if new_data is None:
                            continue
                        if align == elem_size and (base % elem_size == 0):
                            usable = (size // elem_size) * elem_size
                            if usable <= 0:
                                continue
                            # Fast skip unchanged chunks for changed/increased/decreased
                            if old_data[:usable] == new_data[:usable] and mode_norm in (
                                "changed",
                                "increased",
                                "decreased",
                                "increased_by",
                                "decreased_by",
                            ):
                                continue
                            old_arr = array.array(arr_code)
                            new_arr = array.array(arr_code)
                            old_arr.frombytes(old_data[:usable])
                            new_arr.frombytes(new_data[:usable])
                            for i in range(len(old_arr)):
                                ov = old_arr[i]
                                nv = new_arr[i]
                                if _compare_numeric(ov, nv, mode_norm, tval, tmax, eps, spec.is_float):
                                    off = i * elem_size
                                    write_buf += rec.pack(base + off, new_data[off : off + elem_size])
                                    match_count += 1
                                    if match_count >= max_results:
                                        capped = True
                                        break
                        else:
                            start_align = (align - (base % align)) % align
                            unpack_from = struct.unpack_from
                            for off in range(start_align, size - elem_size + 1, align):
                                ov = unpack_from(spec.fmt, old_data, off)[0]
                                nv = unpack_from(spec.fmt, new_data, off)[0]
                                if _compare_numeric(ov, nv, mode_norm, tval, tmax, eps, spec.is_float):
                                    write_buf += rec.pack(base + off, new_data[off : off + elem_size])
                                    match_count += 1
                                    if match_count >= max_results:
                                        capped = True
                                        break
                        if len(write_buf) >= 262144:
                            bf.write(write_buf)
                            write_buf.clear()
                    if write_buf:
                        bf.write(write_buf)

            tmp_bin.replace(paths["bin"])
            new_meta = {
                "session_id": sid,
                "pid": proc.pid,
                "process_name": proc.name,
                "ptr_size": proc.ptr_size,
                "value_type": norm_type,
                "stage": "candidates",
                "scan_num": int(meta.get("scan_num", 1)) + 1,
                "last_mode": mode_norm,
                "alignment": align,
                "elem_size": elem_size,
                "count": match_count,
                "capped": capped,
                "epsilon": eps,
            }
            self._write_meta(sid, new_meta)
            preview = self._enrich_preview(proc, new_meta, preview_limit)
            return {
                "ok": True,
                "session_id": sid,
                "pid": proc.pid,
                "value_type": norm_type,
                "mode": mode_norm,
                "scan_num": new_meta["scan_num"],
                "prev_count": prev_count,
                "count": match_count,
                "capped": capped,
                "elapsed_ms": round((time.perf_counter() - t0) * 1000, 1),
                "results": preview,
                "truncated": match_count > len(preview),
            }

        # Case 2: narrowing existing candidate list (with coalesced page reads!)
        undo_bin = paths["undo_bin"]
        if not undo_bin.exists():
            raise MemoryErrorEx(f"Candidate buffer missing for session '{sid}'. Run first_scan again.")

        elem_size = int(meta["elem_size"])
        is_all = norm_type == "all_numeric"

        # Read candidates in sorted batches, coalesce nearby reads into single RPM calls
        def _iter_candidates():
            with open(undo_bin, "rb") as f:
                if is_all:
                    while True:
                        blob = f.read(ALL_NUM_REC_SIZE * 4096)
                        if not blob:
                            break
                        for addr, tid, raw8 in ALL_NUM_REC.iter_unpack(blob):
                            tname = ALL_NUM_ID_TO_TYPE[tid]
                            yield addr, tname, raw8[: VALUE_TYPES[tname].size]
                else:
                    rec_sz = 8 + elem_size
                    rec = struct.Struct(f"<Q{elem_size}s")
                    while True:
                        blob = f.read(rec_sz * 4096)
                        if not blob:
                            break
                        for addr, raw in rec.iter_unpack(blob):
                            yield addr, norm_type, raw

        def _fetch_group(group: list[tuple[int, str, bytes]]) -> list[tuple[int, str, bytes, Optional[bytes]]]:
            if not group:
                return []
            start = group[0][0]
            end = max(a + len(r) for a, _, r in group)
            buf = proc.read_bytes_safe(start, end - start)
            out: list[tuple[int, str, bytes, Optional[bytes]]] = []
            if buf is not None:
                for a, tn, prev_r in group:
                    off = a - start
                    out.append((a, tn, prev_r, buf[off : off + len(prev_r)]))
            else:
                # Fallback per-candidate if a boundary page became unreadable
                for a, tn, prev_r in group:
                    out.append((a, tn, prev_r, proc.read_bytes_safe(a, len(prev_r))))
            return out

        parsed_targets_map: dict[str, tuple[Any, Any, bool]] = {}
        if is_all:
            for tn in ALL_NUMERIC_TYPES:
                sp = VALUE_TYPES[tn]
                tv = parse_number(value, sp) if needs_target else None
                tm = parse_number(value_max, sp) if (mode_norm == "range" and value_max is not None) else None
                parsed_targets_map[tn] = (tv, tm, sp.is_float)
        elif not VALUE_TYPES[norm_type].is_string and not VALUE_TYPES[norm_type].is_bytes:
            sp = VALUE_TYPES[norm_type]
            tv = parse_number(value, sp) if needs_target else None
            tm = parse_number(value_max, sp) if (mode_norm == "range" and value_max is not None) else None
            parsed_targets_map[norm_type] = (tv, tm, sp.is_float)

        target_fixed_bytes: Optional[bytes] = None
        if not is_all and (VALUE_TYPES[norm_type].is_string or VALUE_TYPES[norm_type].is_bytes) and needs_target:
            target_fixed_bytes = encode_value(value, norm_type)

        out_rec = ALL_NUM_REC if is_all else struct.Struct(f"<Q{elem_size}s")

        with open(tmp_bin, "wb") as bf:
            write_buf = bytearray()
            group: list[tuple[int, str, bytes]] = []
            grp_start = 0
            grp_end = 0

            def _process_group(g: list[tuple[int, str, bytes]]) -> None:
                nonlocal match_count, capped
                for addr, tn, prev_r, curr_r in _fetch_group(g):
                    if match_count >= max_results:
                        capped = True
                        return
                    if curr_r is None or len(curr_r) < len(prev_r):
                        continue
                    sp = VALUE_TYPES[tn]
                    if sp.is_string or sp.is_bytes:
                        matched = False
                        if mode_norm == "changed":
                            matched = curr_r != prev_r
                        elif mode_norm == "unchanged":
                            matched = curr_r == prev_r
                        elif mode_norm == "exact" and target_fixed_bytes is not None:
                            matched = curr_r[: len(target_fixed_bytes)] == target_fixed_bytes
                        elif mode_norm == "not_equal" and target_fixed_bytes is not None:
                            matched = curr_r[: len(target_fixed_bytes)] != target_fixed_bytes
                        if matched:
                            write_buf.extend(out_rec.pack(addr, curr_r))
                            match_count += 1
                    else:
                        ov = decode_value_raw(prev_r, tn)
                        nv = decode_value_raw(curr_r, tn)
                        tv, tm, is_flt = parsed_targets_map[tn]
                        if _compare_numeric(ov, nv, mode_norm, tv, tm, eps, is_flt):
                            if is_all:
                                tid = ALL_NUM_TYPE_TO_ID[tn]
                                write_buf.extend(out_rec.pack(addr, tid, curr_r.ljust(8, b"\x00")))
                            else:
                                write_buf.extend(out_rec.pack(addr, curr_r))
                            match_count += 1

            for addr, tn, prev_r in _iter_candidates():
                end_a = addr + len(prev_r)
                if not group:
                    group.append((addr, tn, prev_r))
                    grp_start = addr
                    grp_end = end_a
                elif addr >= grp_start and (addr - grp_end) <= COALESCE_GAP and (end_a - grp_start) <= COALESCE_MAX_SPAN:
                    group.append((addr, tn, prev_r))
                    if end_a > grp_end:
                        grp_end = end_a
                else:
                    _process_group(group)
                    group = [(addr, tn, prev_r)]
                    grp_start = addr
                    grp_end = end_a
                    if len(write_buf) >= 262144:
                        bf.write(write_buf)
                        write_buf.clear()
                    if capped:
                        break
            if group and not capped:
                _process_group(group)
            if write_buf:
                bf.write(write_buf)

        tmp_bin.replace(paths["bin"])
        new_meta = dict(meta)
        new_meta["scan_num"] = int(meta.get("scan_num", 1)) + 1
        new_meta["last_mode"] = mode_norm
        new_meta["count"] = match_count
        new_meta["capped"] = capped
        new_meta["epsilon"] = eps
        self._write_meta(sid, new_meta)

        preview = self._enrich_preview(proc, new_meta, preview_limit)
        return {
            "ok": True,
            "session_id": sid,
            "pid": proc.pid,
            "value_type": norm_type,
            "mode": mode_norm,
            "scan_num": new_meta["scan_num"],
            "prev_count": prev_count,
            "count": match_count,
            "eliminated": max(0, prev_count - match_count),
            "capped": capped,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000, 1),
            "results": preview,
            "truncated": match_count > len(preview),
        }

    def undo_scan(self, proc: Optional[ProcessHandle] = None, session_id: str = "default") -> dict[str, object]:
        sid = _safe_session_name(session_id)
        paths = self._paths(sid)
        if not paths["undo_meta"].exists():
            raise MemoryErrorEx(f"No previous scan state available to undo for session '{sid}'.")
        meta = json.loads(paths["undo_meta"].read_text(encoding="utf-8"))
        paths["meta"].write_bytes(paths["undo_meta"].read_bytes())
        if paths["undo_bin"].exists():
            if paths["bin"].exists():
                paths["bin"].unlink()
            paths["undo_bin"].replace(paths["bin"])
        paths["undo_meta"].unlink()
        preview = self._enrich_preview(proc, meta, 20) if proc and proc.pid == int(meta["pid"]) else []
        return {
            "ok": True,
            "session_id": sid,
            "restored_scan_num": meta.get("scan_num"),
            "stage": meta.get("stage"),
            "count": meta.get("count"),
            "results": preview,
        }
