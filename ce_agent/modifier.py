"""Memory writer with verification, undo log, value freezer, and cheat tables."""

from __future__ import annotations

import json
from pathlib import Path
import threading
import time
from typing import Any, Optional
import xml.etree.ElementTree as ET

from .process import MemoryErrorEx, ProcessHandle
from .types import decode_value, encode_value, fmt_addr, normalize_type


class UndoManager:
    """Persistent stack of original bytes written by the modifier."""

    def __init__(self, data_dir: Path, max_entries: int = 200):
        self.path = Path(data_dir) / "undo_log.json"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.max_entries = max_entries
        self._lock = threading.Lock()

    def _load(self) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        try:
            return json.loads(self.path.read_text(encoding="utf-8"))
        except Exception:
            return []

    def _save(self, items: list[dict[str, Any]]) -> None:
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(items[-self.max_entries :], ensure_ascii=False, indent=2), encoding="utf-8")
        tmp.replace(self.path)

    def push(
        self,
        pid: int,
        addr: int,
        expr: str,
        value_type: str,
        old_bytes: bytes,
        new_bytes: bytes,
        label: str = "",
    ) -> int:
        with self._lock:
            items = self._load()
            entry_id = (int(items[-1]["id"]) + 1) if items else 1
            items.append(
                {
                    "id": entry_id,
                    "pid": pid,
                    "address": addr,
                    "expr": expr,
                    "value_type": value_type,
                    "old_hex": old_bytes.hex(),
                    "new_hex": new_bytes.hex(),
                    "label": label,
                    "ts": round(time.time(), 3),
                }
            )
            self._save(items)
            return entry_id

    def list_entries(self, limit: int = 20) -> list[dict[str, Any]]:
        with self._lock:
            items = self._load()
        return list(reversed(items[-max(1, limit) :]))

    def pop_and_restore(self, proc: ProcessHandle, count: int = 1, unprotect: bool = True) -> dict[str, object]:
        restored: list[dict[str, object]] = []
        with self._lock:
            items = self._load()
            taken = 0
            while items and taken < count:
                entry = items.pop()
                if int(entry["pid"]) != proc.pid:
                    # Keep foreign PID entries? Stop to avoid restoring out-of-order.
                    items.append(entry)
                    break
                addr = int(entry["address"])
                old_b = bytes.fromhex(str(entry["old_hex"]))
                proc.write_bytes(addr, old_b, unprotect=unprotect)
                check = proc.read_bytes_safe(addr, len(old_b))
                restored.append(
                    {
                        "id": entry["id"],
                        "address": fmt_addr(addr, proc.ptr_size),
                        "expr": entry.get("expr", ""),
                        "restored_value": decode_value(old_b, str(entry["value_type"])),
                        "verified": check == old_b,
                    }
                )
                taken += 1
            self._save(items)
        return {
            "ok": True,
            "restored_count": len(restored),
            "remaining_undo": len(items),
            "restored": restored,
        }


def write_value(
    proc: ProcessHandle,
    undo: UndoManager,
    addr_expr: str,
    value: Any,
    value_type: str = "int32",
    unprotect: bool = False,
    verify_delay_ms: int = 0,
    null_terminate: bool = False,
    label: str = "",
) -> dict[str, object]:
    """Safely write a typed value with backup, undo entry, and post-write verification."""
    norm_type = normalize_type(value_type)
    addr, trace = proc.resolve_address_expr(addr_expr)
    payload = encode_value(value, norm_type)
    if null_terminate and norm_type in ("string_ascii", "string_utf8"):
        payload += b"\x00"
    elif null_terminate and norm_type == "string_utf16":
        payload += b"\x00\x00"

    old_bytes = proc.read_bytes(addr, len(payload))
    old_val = decode_value(old_bytes, norm_type)

    bytes_written = proc.write_bytes(addr, payload, unprotect=unprotect)
    undo_id = undo.push(proc.pid, addr, addr_expr, norm_type, old_bytes, payload, label=label)

    if verify_delay_ms > 0:
        time.sleep(min(verify_delay_ms, 5000) / 1000.0)

    readback = proc.read_bytes_safe(addr, len(payload))
    verified = readback == payload
    after_val = decode_value(readback, norm_type) if readback is not None else None

    result: dict[str, object] = {
        "ok": True,
        "address": fmt_addr(addr, proc.ptr_size),
        "symbol": proc.symbolize(addr),
        "expr": addr_expr,
        "type": norm_type,
        "bytes_written": bytes_written,
        "old_value": old_val,
        "written_value": decode_value(payload, norm_type),
        "verified_value": after_val,
        "verified": verified,
        "undo_id": undo_id,
    }
    if len(trace) > 1:
        result["resolved_trace"] = trace
    if not verified:
        result["overwritten_immediately"] = True
        result["hint"] = (
            "The target process immediately changed this address back (common for display copies or server/tick-driven stats). "
            "Try freezing this address with ce_freeze, or scan for the underlying authoritative value / pointer chain."
        )
    return result


def batch_write(
    proc: ProcessHandle,
    undo: UndoManager,
    items: list[dict[str, Any]],
    unprotect: bool = False,
    verify_delay_ms: int = 0,
) -> dict[str, object]:
    results: list[dict[str, object]] = []
    ok_count = 0
    for it in items:
        try:
            r = write_value(
                proc,
                undo,
                addr_expr=str(it["address"]),
                value=it["value"],
                value_type=str(it.get("type", "int32")),
                unprotect=bool(it.get("unprotect", unprotect)),
                verify_delay_ms=int(it.get("verify_delay_ms", verify_delay_ms)),
                null_terminate=bool(it.get("null_terminate", False)),
                label=str(it.get("label", "")),
            )
            ok_count += 1
            results.append(r)
        except Exception as exc:
            results.append({"ok": False, "address": it.get("address"), "error": str(exc)})
    return {
        "ok": ok_count == len(items),
        "total": len(items),
        "succeeded": ok_count,
        "failed": len(items) - ok_count,
        "results": results,
    }


class FreezeManager:
    """Thread-safe value freezer for pinning memory values in an attached process."""

    def __init__(self, data_dir: Path):
        self.path = Path(data_dir) / "freeze.json"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._entries: dict[str, dict[str, Any]] = {}
        self._stop_evt = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._proc_getter = None
        self._next_id = 1
        self._load()

    def _load(self) -> None:
        if not self.path.exists():
            return
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(data, list):
                for e in data:
                    fid = str(e.get("id"))
                    if fid:
                        self._entries[fid] = e
                        if fid.startswith("f") and fid[1:].isdigit():
                            self._next_id = max(self._next_id, int(fid[1:]) + 1)
        except Exception:
            pass

    def _save(self) -> None:
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(list(self._entries.values()), ensure_ascii=False, indent=2), encoding="utf-8")
        tmp.replace(self.path)

    def bind_process_getter(self, getter) -> None:
        self._proc_getter = getter

    def ensure_running(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_evt.clear()
        self._thread = threading.Thread(target=self._loop, name="ce-agent-freezer", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_evt.set()
        if self._thread is not None:
            self._thread.join(timeout=1.5)
            self._thread = None

    def _loop(self) -> None:
        while not self._stop_evt.is_set():
            min_sleep = 0.05
            with self._lock:
                active = [e for e in self._entries.values() if e.get("enabled", True)]
            if not active or self._proc_getter is None:
                self._stop_evt.wait(0.1)
                continue

            proc: Optional[ProcessHandle] = self._proc_getter()
            if proc is None or not proc.is_alive():
                self._stop_evt.wait(0.2)
                continue

            now = time.perf_counter()
            for e in active:
                if int(e.get("pid", 0)) != proc.pid:
                    continue
                interval_s = max(0.01, int(e.get("interval_ms", 50)) / 1000.0)
                min_sleep = min(min_sleep, interval_s)
                last_tick = float(e.get("_last_tick", 0.0))
                if now - last_tick < interval_s:
                    continue
                e["_last_tick"] = now
                try:
                    expr = str(e["expr"])
                    payload = bytes.fromhex(str(e["payload_hex"]))
                    addr, _ = proc.resolve_address_expr(expr)
                    curr = proc.read_bytes_safe(addr, len(payload))
                    if curr != payload:
                        proc.write_bytes(addr, payload, unprotect=bool(e.get("unprotect", False)))
                        e["rewrite_count"] = int(e.get("rewrite_count", 0)) + 1
                    e["tick_count"] = int(e.get("tick_count", 0)) + 1
                    e["last_address"] = fmt_addr(addr, proc.ptr_size)
                    e["last_error"] = ""
                except Exception as exc:
                    e["error_count"] = int(e.get("error_count", 0)) + 1
                    e["last_error"] = str(exc)

            self._stop_evt.wait(min_sleep)

    def add(
        self,
        proc: ProcessHandle,
        addr_expr: str,
        value: Any,
        value_type: str = "int32",
        interval_ms: int = 50,
        unprotect: bool = False,
        label: str = "",
        start_thread: bool = True,
    ) -> dict[str, object]:
        norm_type = normalize_type(value_type)
        payload = encode_value(value, norm_type)
        addr, _ = proc.resolve_address_expr(addr_expr)
        # Perform immediate initial write to verify address is writable
        proc.write_bytes(addr, payload, unprotect=unprotect)

        with self._lock:
            fid = f"f{self._next_id}"
            self._next_id += 1
            entry: dict[str, Any] = {
                "id": fid,
                "pid": proc.pid,
                "process_name": proc.name,
                "expr": addr_expr,
                "last_address": fmt_addr(addr, proc.ptr_size),
                "type": norm_type,
                "value": decode_value(payload, norm_type),
                "payload_hex": payload.hex(),
                "interval_ms": max(10, min(int(interval_ms), 5000)),
                "unprotect": bool(unprotect),
                "label": label,
                "enabled": True,
                "tick_count": 1,
                "rewrite_count": 1,
                "error_count": 0,
                "last_error": "",
            }
            self._entries[fid] = entry
            self._save()

        if start_thread:
            self.ensure_running()
        return {"ok": True, "entry": _public_freeze_entry(entry)}

    def remove(self, freeze_id: str = "", clear_all: bool = False) -> dict[str, object]:
        with self._lock:
            if clear_all:
                n = len(self._entries)
                self._entries.clear()
                self._save()
                return {"ok": True, "removed": n, "remaining": 0}
            if freeze_id not in self._entries:
                raise MemoryErrorEx(f"Freeze entry '{freeze_id}' not found.")
            del self._entries[freeze_id]
            self._save()
            return {"ok": True, "removed": 1, "id": freeze_id, "remaining": len(self._entries)}

    def list_all(self) -> dict[str, object]:
        with self._lock:
            entries = [_public_freeze_entry(e) for e in self._entries.values()]
        return {
            "ok": True,
            "running": bool(self._thread and self._thread.is_alive()),
            "count": len(entries),
            "entries": entries,
        }


def _public_freeze_entry(e: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in e.items() if not k.startswith("_") and k != "payload_hex"}


# ---------- Cheat Table (.json & basic Cheat Engine .CT XML) ----------

_CE_XML_TYPE_MAP = {
    "Byte": "uint8",
    "2 Bytes": "int16",
    "4 Bytes": "int32",
    "8 Bytes": "int64",
    "Float": "float",
    "Double": "double",
    "String": "string_utf8",
    "Array of byte": "aob",
}
_TO_CE_XML_TYPE = {v: k for k, v in _CE_XML_TYPE_MAP.items()}
_TO_CE_XML_TYPE["uint16"] = "2 Bytes"
_TO_CE_XML_TYPE["uint32"] = "4 Bytes"
_TO_CE_XML_TYPE["uint64"] = "8 Bytes"
_TO_CE_XML_TYPE["int8"] = "Byte"
_TO_CE_XML_TYPE["string_ascii"] = "String"


class CheatTableStore:
    """Saves/loads reusable JSON cheat tables and exports/imports basic CE .CT XML."""

    def __init__(self, data_dir: Path):
        self.tables_dir = Path(data_dir) / "tables"
        self.tables_dir.mkdir(parents=True, exist_ok=True)

    def _resolve_path(self, name_or_path: str, ext: str = ".json") -> Path:
        p = Path(name_or_path)
        if p.is_absolute() or os_sep_present(name_or_path):
            return p
        fname = name_or_path if name_or_path.lower().endswith((".json", ".ct")) else f"{name_or_path}{ext}"
        return self.tables_dir / fname

    def save(
        self,
        name_or_path: str,
        entries: list[dict[str, Any]],
        process_name: str = "",
        notes: str = "",
    ) -> dict[str, object]:
        path = self._resolve_path(name_or_path, ".json")
        path.parent.mkdir(parents=True, exist_ok=True)
        norm_entries: list[dict[str, Any]] = []
        for idx, e in enumerate(entries, start=1):
            norm_entries.append(
                {
                    "id": str(e.get("id", f"e{idx}")),
                    "name": str(e.get("name", f"entry_{idx}")),
                    "address": str(e["address"]),
                    "type": normalize_type(str(e.get("type", "int32"))),
                    "value": e.get("value"),
                    "frozen": bool(e.get("frozen", False)),
                    "description": str(e.get("description", "")),
                }
            )
        if path.suffix.lower() == ".ct":
            xml_text = _export_ce_xml(norm_entries)
            path.write_text(xml_text, encoding="utf-8")
            fmt = "ce_xml"
        else:
            payload = {
                "format": "ce-agent-table-v1",
                "process_name": process_name,
                "notes": notes,
                "updated_at": round(time.time(), 3),
                "entries": norm_entries,
            }
            path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
            fmt = "json"
        return {"ok": True, "path": str(path), "format": fmt, "count": len(norm_entries)}

    def load(self, name_or_path: str) -> dict[str, object]:
        path = self._resolve_path(name_or_path, ".json")
        if not path.exists():
            raise MemoryErrorEx(f"Cheat table not found: {path}")
        text = path.read_text(encoding="utf-8")
        if path.suffix.lower() == ".ct" or text.lstrip().startswith("<?xml") or text.lstrip().startswith("<CheatTable"):
            entries = _import_ce_xml(text)
            return {"ok": True, "path": str(path), "format": "ce_xml", "count": len(entries), "entries": entries}
        data = json.loads(text)
        entries = list(data.get("entries", []))
        return {
            "ok": True,
            "path": str(path),
            "format": "json",
            "process_name": data.get("process_name", ""),
            "notes": data.get("notes", ""),
            "count": len(entries),
            "entries": entries,
        }

    def list_tables(self) -> dict[str, object]:
        files = sorted(list(self.tables_dir.glob("*.json")) + list(self.tables_dir.glob("*.ct")))
        return {
            "ok": True,
            "tables_dir": str(self.tables_dir),
            "count": len(files),
            "tables": [{"name": f.name, "path": str(f), "size": f.stat().st_size} for f in files],
        }


def os_sep_present(text: str) -> bool:
    return ("\\" in text) or ("/" in text)


def _export_ce_xml(entries: list[dict[str, Any]]) -> str:
    root = ET.Element("CheatTable", {"CheatEngineTableVersion": "45"})
    ce_entries = ET.SubElement(root, "CheatEntries")
    for idx, e in enumerate(entries):
        ce = ET.SubElement(ce_entries, "CheatEntry")
        ET.SubElement(ce, "ID").text = str(idx)
        ET.SubElement(ce, "Description").text = f'"{e.get("name", "")}"'
        vt = str(e.get("type", "int32"))
        ET.SubElement(ce, "VariableType").text = _TO_CE_XML_TYPE.get(vt, "4 Bytes")
        addr_expr = str(e["address"])
        if "->" in addr_expr:
            parts = [p.strip() for p in addr_expr.split("->")]
            ET.SubElement(ce, "Address").text = parts[0]
            offs = ET.SubElement(ce, "Offsets")
            # CE stores pointer offsets in reverse (innermost/final offset first)
            for off_s in reversed(parts[1:]):
                ET.SubElement(offs, "Offset").text = off_s.lstrip("+").replace("0x", "").replace("0X", "")
        else:
            ET.SubElement(ce, "Address").text = addr_expr
    ET.indent(root, space="  ")
    return '<?xml version="1.0" encoding="utf-8"?>\n' + ET.tostring(root, encoding="unicode")


def _import_ce_xml(xml_text: str) -> list[dict[str, Any]]:
    root = ET.fromstring(xml_text)
    out: list[dict[str, Any]] = []
    for ce in root.findall(".//CheatEntry"):
        desc = (ce.findtext("Description") or "").strip().strip('"')
        vt_raw = (ce.findtext("VariableType") or "4 Bytes").strip()
        vt = _CE_XML_TYPE_MAP.get(vt_raw, "int32")
        base_addr = (ce.findtext("Address") or "").strip()
        if not base_addr:
            continue
        offsets_el = ce.find("Offsets")
        if offsets_el is not None:
            offs = [o.text.strip() for o in offsets_el.findall("Offset") if o.text and o.text.strip()]
            offs.reverse()  # CE XML lists offsets reversed
            addr_expr = base_addr + "".join(f"->0x{o}" if not o.lower().startswith("0x") else f"->{o}" for o in offs)
        else:
            addr_expr = base_addr
        out.append(
            {
                "id": ce.findtext("ID") or str(len(out)),
                "name": desc or f"entry_{len(out)}",
                "address": addr_expr,
                "type": vt,
                "value": None,
                "frozen": False,
                "description": "",
            }
        )
    return out
