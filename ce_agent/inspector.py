"""Inspection, hexdump, candidate ranking, live watch, and pointer scanning."""

from __future__ import annotations

import array
from collections import defaultdict
import json
from pathlib import Path
import struct
import time
from typing import Any, Optional

from .process import MemoryErrorEx, ProcessHandle
from .scanner import ScanStore
from .types import (
    bytes_to_ascii_preview,
    decode_numeric_summary,
    decode_value,
    fmt_addr,
    format_value_delta,
    get_type_spec,
    normalize_type,
    parse_int_auto,
)


def get_results(
    proc: ProcessHandle,
    store: ScanStore,
    session_id: str = "default",
    offset: int = 0,
    limit: int = 50,
    module_only: bool = False,
    changed_only: bool = False,
    sort_by: str = "address",
) -> dict[str, object]:
    meta, rows = store.read_candidates_slice(session_id, offset, max(limit * 4, limit) if (module_only or changed_only) else limit)
    if meta.get("stage") == "snapshot":
        return {
            "ok": True,
            "session_id": session_id,
            "stage": "snapshot",
            "count": 0,
            "hint": "Session holds an unknown_initial snapshot. Call next_scan to materialize matching addresses.",
        }

    items: list[dict[str, object]] = []
    for addr, vtype, prev_raw in rows:
        sym = proc.symbolize(addr)
        if module_only and not sym:
            continue
        curr_raw = proc.read_bytes_safe(addr, len(prev_raw))
        prev_val = decode_value(prev_raw, vtype)
        curr_val = decode_value(curr_raw, vtype) if curr_raw is not None else None
        changed = (curr_raw is not None and curr_raw != prev_raw)
        if changed_only and not changed:
            continue
        entry: dict[str, object] = {
            "address": fmt_addr(addr, proc.ptr_size),
            "address_int": addr,
            "symbol": sym,
            "type": vtype,
            "prev": prev_val,
            "value": curr_val,
            "delta": format_value_delta(prev_val, curr_val, vtype),
            "changed": changed,
        }
        if vtype == "aob" and curr_raw is not None:
            entry["ascii"] = bytes_to_ascii_preview(curr_raw, 32)
        items.append(entry)
        if len(items) >= limit:
            break

    if sort_by == "symbol_first":
        items.sort(key=lambda r: (0 if r["symbol"] else 1, int(r["address_int"])))
    elif sort_by == "changed_first":
        items.sort(key=lambda r: (0 if r["changed"] else 1, 0 if r["symbol"] else 1, int(r["address_int"])))

    total = int(meta.get("count", 0))
    return {
        "ok": True,
        "session_id": session_id,
        "pid": meta.get("pid"),
        "value_type": meta.get("value_type"),
        "scan_num": meta.get("scan_num"),
        "total_count": total,
        "offset": offset,
        "returned": len(items),
        "truncated": (offset + len(items)) < total,
        "results": items,
    }


def hexdump(
    proc: ProcessHandle,
    addr_expr: str,
    length: int = 128,
    width: int = 16,
    show_types: bool = True,
) -> dict[str, object]:
    addr, trace = proc.resolve_address_expr(addr_expr)
    length = max(1, min(int(length), 4096))
    width = 8 if width == 8 else 16
    raw = proc.read_bytes(addr, length, allow_partial=True)
    lines: list[dict[str, object]] = []
    text_rows: list[str] = []

    for off in range(0, len(raw), width):
        chunk = raw[off : off + width]
        cur_addr = addr + off
        hex_part = " ".join(f"{b:02X}" for b in chunk)
        ascii_part = bytes_to_ascii_preview(chunk, width)
        row_obj: dict[str, object] = {
            "address": fmt_addr(cur_addr, proc.ptr_size),
            "offset": f"+0x{off:X}",
            "hex": hex_part,
            "ascii": ascii_part,
        }
        line = f"{fmt_addr(cur_addr, proc.ptr_size)}  {hex_part:<{width*3-1}}  |{ascii_part:<{width}}|"
        if show_types and len(chunk) >= 4:
            i32 = struct.unpack_from("<i", chunk, 0)[0]
            f32 = struct.unpack_from("<f", chunk, 0)[0]
            row_obj["i32"] = i32
            row_obj["float"] = round(f32, 4) if (-1e7 < f32 < 1e7 and f32 == f32) else str(f32)
            line += f"  i32={i32} f32={row_obj['float']}"
            if len(chunk) >= proc.ptr_size:
                ptr = int.from_bytes(chunk[: proc.ptr_size], "little")
                sym = proc.symbolize(ptr)
                if sym:
                    row_obj["ptr_symbol"] = sym
                    line += f" -> {sym}"
        lines.append(row_obj)
        text_rows.append(line)

    return {
        "ok": True,
        "address": fmt_addr(addr, proc.ptr_size),
        "symbol": proc.symbolize(addr),
        "bytes_read": len(raw),
        "resolved_trace": trace if len(trace) > 1 else None,
        "dump_text": "\n".join(text_rows),
        "rows": lines,
    }


def _find_nearby_strings(raw: bytes, base_addr: int, max_items: int = 4) -> list[dict[str, object]]:
    out: list[dict[str, object]] = []
    cur = bytearray()
    start = 0
    for i, b in enumerate(raw):
        if 32 <= b <= 126:
            if not cur:
                start = i
            cur.append(b)
        else:
            if len(cur) >= 4:
                out.append({"offset": f"+0x{start:X}", "text": cur.decode("ascii", errors="ignore")[:32]})
                if len(out) >= max_items:
                    return out
            cur.clear()
    if len(cur) >= 4 and len(out) < max_items:
        out.append({"offset": f"+0x{start:X}", "text": cur.decode("ascii", errors="ignore")[:32]})
    return out


def inspect_candidates(
    proc: ProcessHandle,
    store: ScanStore,
    session_id: str = "default",
    addresses: Optional[list[str]] = None,
    limit: int = 12,
    window_bytes: int = 32,
) -> dict[str, object]:
    """Dissect surrounding memory around candidate addresses and score likelihood."""
    window = max(8, min(int(window_bytes), 128))
    targets: list[tuple[int, str, Optional[bytes]]] = []

    if addresses:
        for expr in addresses[:limit]:
            addr, _ = proc.resolve_address_expr(expr)
            targets.append((addr, "int32", None))
    else:
        meta, rows = store.read_candidates_slice(session_id, 0, limit)
        if meta.get("stage") == "snapshot":
            raise MemoryErrorEx("Cannot inspect unknown_initial snapshot; narrow with next_scan first.")
        for addr, vt, prev_raw in rows:
            targets.append((addr, vt, prev_raw))

    items: list[dict[str, object]] = []
    for addr, vtype, prev_raw in targets:
        sym = proc.symbolize(addr)
        score = 0
        notes: list[str] = []
        if sym:
            score += 40
            notes.append("static_module_address")
        if addr % 8 == 0:
            score += 10
            notes.append("8byte_aligned")
        elif addr % 4 == 0:
            score += 5
            notes.append("4byte_aligned")

        curr_raw = proc.read_bytes_safe(addr, len(prev_raw) if prev_raw else 8)
        curr_val = decode_value(curr_raw, vtype) if curr_raw else None
        prev_val = decode_value(prev_raw, vtype) if prev_raw else None
        if prev_raw is not None and curr_raw is not None and curr_raw != prev_raw:
            score += 20
            notes.append("changed_since_scan")

        # Surround struct snippet
        start = max(0, addr - window)
        total_len = (addr - start) + window
        ctx = proc.read_bytes_safe(start, total_len) or b""
        rel_target = addr - start
        neighbors: list[dict[str, object]] = []
        for rel in range(-16, 20, 4):
            pos = rel_target + rel
            if rel == 0 or pos < 0 or pos + 4 > len(ctx):
                continue
            i32 = struct.unpack_from("<i", ctx, pos)[0]
            f32 = struct.unpack_from("<f", ctx, pos)[0]
            # Filter out noise pointers/zeros except compact meaningful values
            if i32 == 0:
                continue
            if -100000 <= i32 <= 10000000:
                neighbors.append({"offset": f"{'+' if rel > 0 else '-'}0x{abs(rel):X}", "i32": i32})
            elif 0.001 <= abs(f32) <= 100000.0 and f32 == f32:
                neighbors.append({"offset": f"{'+' if rel > 0 else '-'}0x{abs(rel):X}", "float": round(f32, 3)})

        if len(neighbors) >= 2:
            score += 15
            notes.append("structured_neighbors")

        nearby_strs = _find_nearby_strings(ctx, start, max_items=3) if ctx else []
        if nearby_strs:
            score += 10
            notes.append("nearby_ascii_string")

        items.append(
            {
                "address": fmt_addr(addr, proc.ptr_size),
                "symbol": sym,
                "type": vtype,
                "prev": prev_val,
                "value": curr_val,
                "score": score,
                "notes": notes,
                "interpretations": decode_numeric_summary(curr_raw or b"", proc.ptr_size),
                "neighbors": neighbors[:8],
                "nearby_strings": nearby_strs,
            }
        )

    items.sort(key=lambda r: -int(r["score"]))
    return {
        "ok": True,
        "count": len(items),
        "candidates": items,
    }


def watch_addresses(
    proc: ProcessHandle,
    addresses: list[str],
    value_type: str = "int32",
    duration_ms: int = 2000,
    interval_ms: int = 100,
    max_samples_per_addr: int = 20,
) -> dict[str, object]:
    """Poll one or more expressions over time and report which values mutated."""
    norm_type = normalize_type(value_type)
    spec = get_type_spec(norm_type)
    read_len = max(spec.size, 1) if spec.size > 0 else 32
    duration_ms = max(50, min(int(duration_ms), 30000))
    interval_ms = max(10, min(int(interval_ms), 5000))

    resolved: list[tuple[str, int, str]] = []
    for expr in addresses:
        addr, _ = proc.resolve_address_expr(expr)
        resolved.append((expr, addr, proc.symbolize(addr)))

    history: dict[int, list[dict[str, object]]] = {i: [] for i in range(len(resolved))}
    last_vals: dict[int, Any] = {}
    changes: dict[int, int] = {i: 0 for i in range(len(resolved))}
    first_vals: dict[int, Any] = {}

    t_start = time.perf_counter()
    deadline = t_start + duration_ms / 1000.0
    ticks = 0

    while True:
        elapsed = round((time.perf_counter() - t_start) * 1000, 1)
        for i, (_expr, addr, _sym) in enumerate(resolved):
            raw = proc.read_bytes_safe(addr, read_len)
            val = decode_value(raw, norm_type) if raw is not None else None
            if i not in first_vals:
                first_vals[i] = val
                history[i].append({"t_ms": elapsed, "value": val})
            elif val != last_vals.get(i):
                changes[i] += 1
                if len(history[i]) < max_samples_per_addr:
                    history[i].append({"t_ms": elapsed, "value": val})
            last_vals[i] = val
        ticks += 1
        if time.perf_counter() >= deadline:
            break
        time.sleep(interval_ms / 1000.0)

    report: list[dict[str, object]] = []
    for i, (expr, addr, sym) in enumerate(resolved):
        fv = first_vals.get(i)
        lv = last_vals.get(i)
        vals_only = [s["value"] for s in history[i] if isinstance(s["value"], (int, float))]
        report.append(
            {
                "expr": expr,
                "address": fmt_addr(addr, proc.ptr_size),
                "symbol": sym,
                "first": fv,
                "last": lv,
                "delta": format_value_delta(fv, lv, norm_type),
                "change_count": changes[i],
                "min": min(vals_only) if vals_only else None,
                "max": max(vals_only) if vals_only else None,
                "timeline": history[i],
            }
        )

    report.sort(key=lambda r: -int(r["change_count"]))
    return {
        "ok": True,
        "value_type": norm_type,
        "duration_ms": duration_ms,
        "interval_ms": interval_ms,
        "ticks": ticks,
        "watched": report,
    }


def pointer_resolve_batch(
    proc: ProcessHandle,
    expressions: list[str],
    value_type: str = "int32",
    read_len: int = 0,
) -> dict[str, object]:
    norm_type = normalize_type(value_type)
    spec = get_type_spec(norm_type)
    sz = read_len if read_len > 0 else (spec.size if spec.size > 0 else 32)
    results: list[dict[str, object]] = []
    for expr in expressions:
        try:
            addr, trace = proc.resolve_address_expr(expr)
            raw = proc.read_bytes_safe(addr, sz)
            val = decode_value(raw, norm_type) if raw is not None else None
            results.append(
                {
                    "ok": True,
                    "expr": expr,
                    "address": fmt_addr(addr, proc.ptr_size),
                    "symbol": proc.symbolize(addr),
                    "type": norm_type,
                    "value": val,
                    "trace": trace,
                }
            )
        except MemoryErrorEx as exc:
            results.append({"ok": False, "expr": expr, "error": str(exc)})
    return {"ok": True, "count": len(results), "results": results}


def pointer_scan(
    proc: ProcessHandle,
    target_expr: str,
    max_depth: int = 2,
    max_offset: int = 0x400,
    static_modules: Optional[list[str]] = None,
    extra_roots: Optional[list[str]] = None,
    max_results: int = 25,
    max_targets_per_level: int = 4000,
    max_total_mb: int = 256,
    timeout_s: float = 15.0,
) -> dict[str, object]:
    """Reverse BFS pointer scanner discovering static module->offset chains to target_expr.

    Uses page-bucketed O(1) lookup tables over writable committed memory.
    """
    t0 = time.perf_counter()
    deadline = t0 + max(1.0, min(float(timeout_s), 60.0))
    target_addr, _ = proc.resolve_address_expr(target_expr)
    max_depth = max(1, min(int(max_depth), 4))
    max_offset = max(0, min(int(max_offset), 0x10000))
    ptr_size = proc.ptr_size
    arr_code = "Q" if ptr_size == 8 else "I"
    main_mod = proc.modules[0].name.lower() if proc.modules else ""
    filter_mods = {m.lower() for m in static_modules} if static_modules else None

    explicit_root_addrs: set[int] = set()
    if extra_roots:
        for rexp in extra_roots:
            try:
                ra, _ = proc.resolve_address_expr(rexp)
                explicit_root_addrs.add(ra)
            except Exception:
                continue

    # Collect writable regions (cap total bytes to keep pure-Python scan responsive)
    all_regions = proc.list_regions(writable_only=True, include_image=True, include_private=True, include_mapped=False)
    mem_chunks: list[tuple[int, bytes, bool, str]] = []
    # Prioritize image modules first, then private heap
    all_regions.sort(key=lambda r: (0 if r.mtype == 0x1000000 else 1, r.size))
    cap_bytes = max(16, int(max_total_mb)) * 1024 * 1024
    loaded_bytes = 0

    for reg in all_regions:
        if time.perf_counter() >= deadline or loaded_bytes >= cap_bytes:
            break
        sym_mod = ""
        is_static = False
        if reg.mtype == 0x1000000:
            sym = proc.symbolize(reg.base)
            if sym:
                sym_mod = sym.split("+", 1)[0]
                if filter_mods is None or sym_mod.lower() in filter_mods:
                    is_static = True
        take = min(reg.size, cap_bytes - loaded_bytes)
        if take < ptr_size:
            continue
        raw = proc.read_bytes_safe(reg.base, take)
        if not raw:
            continue
        mem_chunks.append((reg.base, raw, is_static, sym_mod))
        loaded_bytes += len(raw)

    # Also ensure explicit_root_addrs are captured even if outside cap
    for ra in explicit_root_addrs:
        raw = proc.read_bytes_safe(ra, ptr_size)
        if raw:
            mem_chunks.append((ra, raw, True, "EXTRA_ROOT"))

    # Level-by-level reverse BFS: frontier maps node_addr -> chain of offsets from node_addr to target_addr
    frontier: dict[int, tuple[int, ...]] = {target_addr: ()}
    seen_nodes: set[int] = {target_addr}
    found_chains: list[dict[str, object]] = []
    found_exprs: set[str] = set()

    def _build_buckets(nodes: list[int]) -> dict[int, list[int]]:
        buckets: dict[int, list[int]] = defaultdict(list)
        for n in nodes:
            buckets[n >> 12].append(n)
        return buckets

    for depth in range(1, max_depth + 1):
        if time.perf_counter() >= deadline or len(found_chains) >= max_results or not frontier:
            break
        node_list = list(frontier.keys())
        buckets = _build_buckets(node_list)
        next_frontier: dict[int, tuple[int, ...]] = {}

        for base, raw, is_static, sym_mod in mem_chunks:
            if time.perf_counter() >= deadline or len(found_chains) >= max_results:
                break
            usable = (len(raw) // ptr_size) * ptr_size
            if usable <= 0:
                continue
            vals = array.array(arr_code)
            vals.frombytes(raw[:usable])
            for idx, ptr_val in enumerate(vals):
                if ptr_val == 0 or ptr_val < 0x10000:
                    continue
                b_lo = ptr_val >> 12
                b_hi = (ptr_val + max_offset) >> 12
                cand_nodes: list[int] = []
                if b_lo in buckets:
                    cand_nodes.extend(buckets[b_lo])
                if b_hi != b_lo and b_hi in buckets:
                    cand_nodes.extend(buckets[b_hi])
                if not cand_nodes:
                    continue

                best_node = -1
                best_off = max_offset + 1
                for n in cand_nodes:
                    diff = n - ptr_val
                    if 0 <= diff <= max_offset and diff < best_off:
                        best_off = diff
                        best_node = n
                if best_node == -1:
                    continue

                holder_addr = base + idx * ptr_size
                chain = (best_off,) + frontier[best_node]

                if is_static or holder_addr in explicit_root_addrs:
                    if holder_addr in explicit_root_addrs:
                        base_label = fmt_addr(holder_addr, ptr_size)
                    else:
                        base_label = proc.symbolize(holder_addr) or fmt_addr(holder_addr, ptr_size)
                    expr = base_label + "".join(f"->0x{off:X}" for off in chain)
                    if expr not in found_exprs:
                        found_exprs.add(expr)
                        is_main = bool(main_mod and sym_mod.lower() == main_mod)
                        found_chains.append(
                            {
                                "expr": expr,
                                "base": base_label,
                                "base_address": fmt_addr(holder_addr, ptr_size),
                                "module": sym_mod,
                                "is_main_module": is_main,
                                "depth": depth,
                                "offsets": [f"0x{off:X}" for off in chain],
                                "score": (100 if is_main else (70 if holder_addr in explicit_root_addrs else 50))
                                - depth * 10
                                - (sum(chain) // 64),
                            }
                        )
                        if len(found_chains) >= max_results:
                            break
                elif depth < max_depth and len(next_frontier) < max_targets_per_level:
                    if holder_addr not in seen_nodes:
                        seen_nodes.add(holder_addr)
                        next_frontier[holder_addr] = chain

        frontier = next_frontier

    found_chains.sort(key=lambda c: -int(c["score"]))

    # Live-verify every returned chain resolves cleanly back to target_addr
    verified_chains: list[dict[str, object]] = []
    for ch in found_chains:
        try:
            resolved_addr, _ = proc.resolve_address_expr(str(ch["expr"]))
            ch["verified"] = (resolved_addr == target_addr)
            ch["resolved_address"] = fmt_addr(resolved_addr, ptr_size)
        except MemoryErrorEx as exc:
            ch["verified"] = False
            ch["verify_error"] = str(exc)
        verified_chains.append(ch)

    return {
        "ok": True,
        "target_address": fmt_addr(target_addr, ptr_size),
        "target_symbol": proc.symbolize(target_addr),
        "max_depth": max_depth,
        "max_offset": f"0x{max_offset:X}",
        "memory_indexed_mb": round(loaded_bytes / (1024 * 1024), 2),
        "chains_found": len(verified_chains),
        "elapsed_ms": round((time.perf_counter() - t0) * 1000, 1),
        "timed_out": time.perf_counter() >= deadline,
        "chains": verified_chains,
    }


class SnapshotManager:
    """Named short-range memory snapshots for struct/region diffing."""

    def __init__(self, data_dir: Path):
        self.snap_dir = Path(data_dir) / "snapshots"
        self.snap_dir.mkdir(parents=True, exist_ok=True)

    def _meta_path(self, name: str) -> Path:
        safe = "".join(c if c.isalnum() or c in "_-." else "_" for c in name.strip()) or "default"
        return self.snap_dir / f"{safe}.json"

    def _bin_path(self, name: str) -> Path:
        safe = "".join(c if c.isalnum() or c in "_-." else "_" for c in name.strip()) or "default"
        return self.snap_dir / f"{safe}.bin"

    def save(self, proc: ProcessHandle, name: str, addr_expr: str, length: int = 256) -> dict[str, object]:
        addr, _ = proc.resolve_address_expr(addr_expr)
        length = max(1, min(int(length), 16 * 1024 * 1024))
        raw = proc.read_bytes(addr, length, allow_partial=True)
        self._bin_path(name).write_bytes(raw)
        meta = {
            "name": name,
            "pid": proc.pid,
            "expr": addr_expr,
            "address": addr,
            "address_hex": fmt_addr(addr, proc.ptr_size),
            "symbol": proc.symbolize(addr),
            "length": len(raw),
            "saved_at": round(time.time(), 3),
        }
        self._meta_path(name).write_text(json.dumps(meta, indent=2), encoding="utf-8")
        return {"ok": True, **meta}

    def diff(
        self,
        proc: ProcessHandle,
        name: str,
        value_type: str = "int32",
        max_diffs: int = 64,
    ) -> dict[str, object]:
        mp = self._meta_path(name)
        bp = self._bin_path(name)
        if not mp.exists() or not bp.exists():
            raise MemoryErrorEx(f"Snapshot '{name}' not found.")
        meta = json.loads(mp.read_text(encoding="utf-8"))
        old_raw = bp.read_bytes()
        addr = int(meta["address"])
        new_raw = proc.read_bytes(addr, len(old_raw), allow_partial=True)
        limit = min(len(old_raw), len(new_raw))

        norm_type = normalize_type(value_type)
        spec = get_type_spec(norm_type)
        step = spec.size if spec.size > 0 else 1

        diffs: list[dict[str, object]] = []
        for off in range(0, limit - step + 1, step):
            ob = old_raw[off : off + step]
            nb = new_raw[off : off + step]
            if ob != nb:
                ov = decode_value(ob, norm_type)
                nv = decode_value(nb, norm_type)
                diffs.append(
                    {
                        "offset": f"+0x{off:X}",
                        "address": fmt_addr(addr + off, proc.ptr_size),
                        "old": ov,
                        "new": nv,
                        "delta": format_value_delta(ov, nv, norm_type),
                        "old_hex": ob.hex(" ").upper(),
                        "new_hex": nb.hex(" ").upper(),
                    }
                )
                if len(diffs) >= max_diffs:
                    break

        return {
            "ok": True,
            "name": name,
            "address": fmt_addr(addr, proc.ptr_size),
            "symbol": proc.symbolize(addr),
            "value_type": norm_type,
            "length": limit,
            "diff_count": len(diffs),
            "truncated": len(diffs) >= max_diffs,
            "diffs": diffs,
        }
