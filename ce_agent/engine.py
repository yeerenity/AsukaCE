"""Unified stateful facade over process, scanner, inspector, and modifier subsystems."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Optional

from . import __version__
from .inspector import (
    SnapshotManager,
    get_results,
    hexdump,
    inspect_candidates,
    pointer_resolve_batch,
    pointer_scan,
    watch_addresses,
)
from .modifier import CheatTableStore, FreezeManager, UndoManager, batch_write, write_value
from .process import MemoryErrorEx, ProcessHandle, list_processes, resolve_pid
from .scanner import ScanStore
from .types import decode_value, fmt_addr, get_type_spec, normalize_type
from .win32 import is_admin


def default_data_dir() -> Path:
    env_dir = os.environ.get("CE_AGENT_DATA_DIR", "").strip()
    if env_dir:
        return Path(env_dir)
    local_app = os.environ.get("LOCALAPPDATA", "").strip()
    if local_app:
        return Path(local_app) / "ce-agent"
    return Path.home() / ".ce-agent"


class CEEngine:
    """Single entry point used by both the MCP server and the CLI."""

    def __init__(self, data_dir: Optional[Path | str] = None, auto_reattach: bool = False):
        self.data_dir = Path(data_dir) if data_dir else default_data_dir()
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self._state_path = self.data_dir / "state.json"

        self.proc: Optional[ProcessHandle] = None
        self.scans = ScanStore(self.data_dir)
        self.undo = UndoManager(self.data_dir)
        self.freezer = FreezeManager(self.data_dir)
        self.freezer.bind_process_getter(lambda: self.proc)
        self.tables = CheatTableStore(self.data_dir)
        self.snapshots = SnapshotManager(self.data_dir)

        if auto_reattach:
            self._try_reattach()

    def _save_state(self) -> None:
        payload = {
            "pid": self.proc.pid if self.proc else None,
            "process_name": self.proc.name if self.proc else "",
        }
        tmp = self._state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        tmp.replace(self._state_path)

    def _try_reattach(self) -> None:
        if not self._state_path.exists():
            return
        try:
            data = json.loads(self._state_path.read_text(encoding="utf-8"))
            pid = data.get("pid")
            if pid:
                h = ProcessHandle(int(pid))
                if h.is_alive():
                    self.proc = h
                else:
                    h.close()
        except Exception:
            pass

    def require_proc(self) -> ProcessHandle:
        if self.proc is None:
            raise MemoryErrorEx(
                "No process attached. Call ce_attach(pid=... or process_name=...) first."
            )
        if not self.proc.is_alive():
            dead_pid = self.proc.pid
            dead_name = self.proc.name
            self.proc.close()
            self.proc = None
            raise MemoryErrorEx(f"Attached process PID {dead_pid} ({dead_name}) has exited.")
        return self.proc

    def close(self) -> None:
        self.freezer.stop()
        if self.proc is not None:
            self.proc.close()
            self.proc = None

    # ---------- Status & process lifecycle ----------

    def status(self) -> dict[str, object]:
        proc_info = None
        if self.proc is not None:
            if self.proc.is_alive():
                proc_info = self.proc.info_dict()
            else:
                self.proc.close()
                self.proc = None
        return {
            "ok": True,
            "version": __version__,
            "is_admin": is_admin(),
            "data_dir": str(self.data_dir),
            "attached": proc_info,
            "scan_sessions": self.scans.list_sessions(),
            "freeze": self.freezer.list_all(),
            "undo_entries": len(self.undo.list_entries(limit=200)),
        }

    def list_processes(
        self,
        name_filter: str = "",
        only_with_windows: bool = False,
        limit: int = 80,
    ) -> dict[str, object]:
        procs = list_processes(name_filter=name_filter, only_with_windows=only_with_windows, limit=limit)
        return {"ok": True, "count": len(procs), "processes": procs}

    def attach(self, pid: Optional[int] = None, process_name: str = "") -> dict[str, object]:
        target_pid = resolve_pid(pid=pid, process_name=process_name)
        new_proc = ProcessHandle(target_pid)
        if self.proc is not None:
            self.proc.close()
        self.proc = new_proc
        self._save_state()
        return {"ok": True, **self.proc.info_dict()}

    def detach(self, clear_freeze: bool = False) -> dict[str, object]:
        prev_pid = self.proc.pid if self.proc else None
        if self.proc is not None:
            self.proc.close()
            self.proc = None
        self._save_state()
        if clear_freeze:
            self.freezer.remove(clear_all=True)
        return {"ok": True, "detached_pid": prev_pid, "cleared_freeze": clear_freeze}

    def list_modules(self, name_filter: str = "", limit: int = 100) -> dict[str, object]:
        proc = self.require_proc()
        mods = proc.refresh_modules()
        needle = name_filter.strip().lower()
        if needle:
            mods = [m for m in mods if needle in m.name.lower() or needle in m.path.lower()]
        total = len(mods)
        shown = [m.to_dict(proc.ptr_size) for m in mods[: max(1, limit)]]
        return {"ok": True, "total_count": total, "returned": len(shown), "modules": shown}

    def list_regions(
        self,
        writable_only: bool = False,
        executable_only: bool = False,
        module_filter: str = "",
        limit: int = 100,
    ) -> dict[str, object]:
        proc = self.require_proc()
        regs = proc.list_regions(
            writable_only=writable_only,
            executable_only=executable_only,
            module_filter=module_filter,
        )
        total = len(regs)
        total_mb = round(sum(r.size for r in regs) / (1024 * 1024), 2)
        shown = [r.to_dict(proc.ptr_size, proc.symbolize(r.base)) for r in regs[: max(1, limit)]]
        return {
            "ok": True,
            "total_regions": total,
            "total_mb": total_mb,
            "returned": len(shown),
            "truncated": total > len(shown),
            "regions": shown,
        }

    # ---------- Scanning ----------

    def first_scan(self, **kwargs: Any) -> dict[str, object]:
        proc = self.require_proc()
        return self.scans.first_scan(proc, **kwargs)

    def next_scan(self, **kwargs: Any) -> dict[str, object]:
        proc = self.require_proc()
        return self.scans.next_scan(proc, **kwargs)

    def undo_scan(self, session_id: str = "default") -> dict[str, object]:
        return self.scans.undo_scan(self.proc, session_id=session_id)

    def get_results(self, **kwargs: Any) -> dict[str, object]:
        proc = self.require_proc()
        return get_results(proc, self.scans, **kwargs)

    def scan_sessions(self, action: str = "list", session_id: str = "default") -> dict[str, object]:
        act = (action or "list").strip().lower()
        if act == "list":
            sessions = self.scans.list_sessions()
            return {"ok": True, "count": len(sessions), "sessions": sessions}
        if act == "clear":
            return self.scans.clear_session(session_id)
        raise ValueError(f"Unsupported scan_sessions action '{action}'. Use 'list' or 'clear'.")

    # ---------- Reading, Writing, Undo ----------

    def read(
        self,
        addresses: list[str],
        value_type: str = "int32",
        length: int = 0,
    ) -> dict[str, object]:
        proc = self.require_proc()
        norm_type = normalize_type(value_type)
        spec = get_type_spec(norm_type)
        read_len = length if length > 0 else (spec.size if spec.size > 0 else 64)
        out: list[dict[str, object]] = []
        for expr in addresses:
            try:
                addr, trace = proc.resolve_address_expr(str(expr))
                raw = proc.read_bytes(addr, read_len, allow_partial=True)
                entry: dict[str, object] = {
                    "ok": True,
                    "expr": str(expr),
                    "address": fmt_addr(addr, proc.ptr_size),
                    "symbol": proc.symbolize(addr),
                    "type": norm_type,
                    "value": decode_value(raw, norm_type),
                    "hex": raw[: min(len(raw), 32)].hex(" ").upper(),
                }
                if len(trace) > 1:
                    entry["resolved_trace"] = trace
                out.append(entry)
            except Exception as exc:
                out.append({"ok": False, "expr": str(expr), "error": str(exc)})
        return {"ok": True, "count": len(out), "results": out}

    def write(
        self,
        address: str,
        value: Any,
        value_type: str = "int32",
        unprotect: bool = False,
        verify_delay_ms: int = 0,
        null_terminate: bool = False,
        label: str = "",
    ) -> dict[str, object]:
        proc = self.require_proc()
        return write_value(
            proc,
            self.undo,
            addr_expr=address,
            value=value,
            value_type=value_type,
            unprotect=unprotect,
            verify_delay_ms=verify_delay_ms,
            null_terminate=null_terminate,
            label=label,
        )

    def batch_write(
        self,
        items: list[dict[str, Any]],
        unprotect: bool = False,
        verify_delay_ms: int = 0,
    ) -> dict[str, object]:
        proc = self.require_proc()
        return batch_write(proc, self.undo, items=items, unprotect=unprotect, verify_delay_ms=verify_delay_ms)

    def undo_write(self, count: int = 1, unprotect: bool = True) -> dict[str, object]:
        proc = self.require_proc()
        return self.undo.pop_and_restore(proc, count=max(1, int(count)), unprotect=unprotect)

    # ---------- Inspection & Pointers ----------

    def hexdump(self, address: str, length: int = 128, width: int = 16, show_types: bool = True) -> dict[str, object]:
        proc = self.require_proc()
        return hexdump(proc, address, length=length, width=width, show_types=show_types)

    def inspect_candidates(self, **kwargs: Any) -> dict[str, object]:
        proc = self.require_proc()
        return inspect_candidates(proc, self.scans, **kwargs)

    def watch(self, **kwargs: Any) -> dict[str, object]:
        proc = self.require_proc()
        return watch_addresses(proc, **kwargs)

    def pointer_resolve(
        self,
        expressions: list[str],
        value_type: str = "int32",
        read_len: int = 0,
    ) -> dict[str, object]:
        proc = self.require_proc()
        return pointer_resolve_batch(proc, expressions, value_type=value_type, read_len=read_len)

    def pointer_scan(
        self,
        target: str,
        max_depth: int = 2,
        max_offset: int = 0x400,
        static_modules: Optional[list[str]] = None,
        extra_roots: Optional[list[str]] = None,
        max_results: int = 25,
        max_total_mb: int = 256,
        timeout_s: float = 15.0,
    ) -> dict[str, object]:
        proc = self.require_proc()
        return pointer_scan(
            proc,
            target_expr=target,
            max_depth=max_depth,
            max_offset=max_offset,
            static_modules=static_modules,
            extra_roots=extra_roots,
            max_results=max_results,
            max_total_mb=max_total_mb,
            timeout_s=timeout_s,
        )

    # ---------- Freeze, Snapshots & Cheat Tables ----------

    def freeze(
        self,
        action: str = "list",
        address: str = "",
        value: Any = None,
        value_type: str = "int32",
        interval_ms: int = 50,
        unprotect: bool = False,
        label: str = "",
        freeze_id: str = "",
        start_thread: bool = True,
    ) -> dict[str, object]:
        act = (action or "list").strip().lower()
        if act == "list":
            return self.freezer.list_all()
        if act == "remove":
            return self.freezer.remove(freeze_id=freeze_id, clear_all=False)
        if act == "clear":
            return self.freezer.remove(clear_all=True)
        if act == "add":
            if not address or value is None:
                raise ValueError("freeze add requires 'address' and 'value'")
            proc = self.require_proc()
            return self.freezer.add(
                proc,
                addr_expr=address,
                value=value,
                value_type=value_type,
                interval_ms=interval_ms,
                unprotect=unprotect,
                label=label,
                start_thread=start_thread,
            )
        raise ValueError(f"Unsupported freeze action '{action}'. Use add/list/remove/clear.")

    def snapshot(
        self,
        action: str = "save",
        name: str = "default",
        address: str = "",
        length: int = 256,
        value_type: str = "int32",
        max_diffs: int = 64,
    ) -> dict[str, object]:
        proc = self.require_proc()
        act = (action or "save").strip().lower()
        if act == "save":
            if not address:
                raise ValueError("snapshot save requires 'address'")
            return self.snapshots.save(proc, name=name, addr_expr=address, length=length)
        if act == "diff":
            return self.snapshots.diff(proc, name=name, value_type=value_type, max_diffs=max_diffs)
        raise ValueError(f"Unsupported snapshot action '{action}'. Use 'save' or 'diff'.")

    def table(
        self,
        action: str = "list",
        name: str = "",
        entries: Optional[list[dict[str, Any]]] = None,
        notes: str = "",
        unprotect: bool = False,
        apply_freeze: bool = False,
    ) -> dict[str, object]:
        act = (action or "list").strip().lower()
        if act == "list":
            return self.tables.list_tables()
        if act == "save":
            if not name:
                raise ValueError("table save requires 'name'")
            pname = self.proc.name if self.proc else ""
            return self.tables.save(name, entries or [], process_name=pname, notes=notes)
        if act == "load":
            if not name:
                raise ValueError("table load requires 'name'")
            loaded = self.tables.load(name)
            # If a process is attached, enrich each entry with live current values
            if self.proc is not None and self.proc.is_alive():
                for e in loaded.get("entries", []):
                    try:
                        addr, _ = self.proc.resolve_address_expr(str(e["address"]))
                        vt = normalize_type(str(e.get("type", "int32")))
                        sp = get_type_spec(vt)
                        sz = sp.size if sp.size > 0 else 32
                        raw = self.proc.read_bytes_safe(addr, sz)
                        e["resolved_address"] = fmt_addr(addr, self.proc.ptr_size)
                        e["live_value"] = decode_value(raw, vt) if raw is not None else None
                    except Exception as exc:
                        e["live_error"] = str(exc)
            return loaded
        if act == "apply":
            if not name:
                raise ValueError("table apply requires 'name'")
            proc = self.require_proc()
            loaded = self.tables.load(name)
            applied: list[dict[str, object]] = []
            for e in loaded.get("entries", []):
                if e.get("value") is None:
                    applied.append({"name": e.get("name"), "skipped": True, "reason": "no_value"})
                    continue
                try:
                    res = write_value(
                        proc,
                        self.undo,
                        addr_expr=str(e["address"]),
                        value=e["value"],
                        value_type=str(e.get("type", "int32")),
                        unprotect=unprotect,
                        label=str(e.get("name", "")),
                    )
                    if apply_freeze and e.get("frozen"):
                        self.freezer.add(
                            proc,
                            addr_expr=str(e["address"]),
                            value=e["value"],
                            value_type=str(e.get("type", "int32")),
                            unprotect=unprotect,
                            label=str(e.get("name", "")),
                        )
                        res["frozen"] = True
                    applied.append({"name": e.get("name"), **res})
                except Exception as exc:
                    applied.append({"name": e.get("name"), "ok": False, "error": str(exc)})
            return {"ok": True, "path": loaded["path"], "applied_count": len(applied), "results": applied}
        raise ValueError(f"Unsupported table action '{action}'. Use list/save/load/apply.")
