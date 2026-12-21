"""Process enumeration, attachment, module symbolization, and memory I/O."""

from __future__ import annotations

import ctypes
from ctypes import wintypes
from dataclasses import dataclass
from typing import Optional

from .types import fmt_addr, parse_int_auto, parse_pointer_expression
from .win32 import (
    ACCESS_QUERY_ONLY,
    ACCESS_RO,
    ACCESS_RW,
    EXECUTABLE_MASK,
    INVALID_HANDLE_VALUE,
    MEM_COMMIT,
    MEM_IMAGE,
    MEM_MAPPED,
    MEM_PRIVATE,
    MODULEENTRY32W,
    MEMORY_BASIC_INFORMATION64,
    PAGE_EXECUTE_READWRITE,
    PAGE_GUARD,
    PAGE_NOACCESS,
    PROCESSENTRY32W,
    READABLE_MASK,
    STILL_ACTIVE,
    TH32CS_SNAPMODULE,
    TH32CS_SNAPMODULE32,
    TH32CS_SNAPPROCESS,
    WRITABLE_MASK,
    format_winerror,
    get_process_memory_bytes,
    get_visible_window_titles,
    kernel32,
    mem_type_to_str,
    protect_to_str,
)


class MemoryErrorEx(RuntimeError):
    def __init__(self, message: str, winerror: int = 0, hint: str = ""):
        super().__init__(message)
        self.winerror = winerror
        self.hint = hint

    def to_dict(self) -> dict[str, object]:
        out: dict[str, object] = {"ok": False, "error": str(self)}
        if self.winerror:
            out["winerror"] = self.winerror
        if self.hint:
            out["hint"] = self.hint
        return out


@dataclass(frozen=True)
class ModuleInfo:
    name: str
    base: int
    size: int
    path: str

    @property
    def end(self) -> int:
        return self.base + self.size

    def to_dict(self, ptr_size: int = 8) -> dict[str, object]:
        return {
            "name": self.name,
            "base": fmt_addr(self.base, ptr_size),
            "base_int": self.base,
            "size": self.size,
            "size_hex": f"0x{self.size:X}",
            "end": fmt_addr(self.end, ptr_size),
            "path": self.path,
        }


@dataclass(frozen=True)
class MemoryRegion:
    base: int
    size: int
    protect: int
    mtype: int
    alloc_base: int
    state: int

    @property
    def end(self) -> int:
        return self.base + self.size

    @property
    def readable(self) -> bool:
        return (
            self.state == MEM_COMMIT
            and not (self.protect & (PAGE_NOACCESS | PAGE_GUARD))
            and bool(self.protect & READABLE_MASK)
        )

    @property
    def writable(self) -> bool:
        return self.readable and bool(self.protect & WRITABLE_MASK)

    @property
    def executable(self) -> bool:
        return self.readable and bool(self.protect & EXECUTABLE_MASK)

    def to_dict(self, ptr_size: int = 8, module_name: str = "") -> dict[str, object]:
        return {
            "base": fmt_addr(self.base, ptr_size),
            "end": fmt_addr(self.end, ptr_size),
            "size": self.size,
            "size_mb": round(self.size / (1024 * 1024), 3),
            "protect": protect_to_str(self.protect),
            "protect_raw": f"0x{self.protect:X}",
            "type": mem_type_to_str(self.mtype),
            "writable": self.writable,
            "executable": self.executable,
            "module": module_name,
        }


def list_processes(
    name_filter: str = "",
    only_with_windows: bool = False,
    limit: int = 80,
) -> list[dict[str, object]]:
    """Enumerate running processes with optional name/title filtering."""
    titles_map = get_visible_window_titles()
    snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if not snap or snap == INVALID_HANDLE_VALUE:
        err = ctypes.get_last_error()
        info = format_winerror(err)
        raise MemoryErrorEx(
            f"CreateToolhelp32Snapshot failed: {info['message']}",
            winerror=err,
            hint=str(info["hint"]),
        )

    needle = name_filter.strip().lower()
    results: list[dict[str, object]] = []
    entry = PROCESSENTRY32W()
    entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)

    try:
        ok = kernel32.Process32FirstW(snap, ctypes.byref(entry))
        while ok:
            pid = int(entry.th32ProcessID)
            name = entry.szExeFile
            win_titles = titles_map.get(pid, [])
            if only_with_windows and not win_titles:
                ok = kernel32.Process32NextW(snap, ctypes.byref(entry))
                continue
            if needle:
                matched = needle in name.lower() or any(needle in t.lower() for t in win_titles)
                if not matched:
                    ok = kernel32.Process32NextW(snap, ctypes.byref(entry))
                    continue

            arch = ""
            mem_mb = 0.0
            exe_path = ""
            if pid > 4:
                h = kernel32.OpenProcess(ACCESS_QUERY_ONLY, False, pid)
                if h:
                    try:
                        wow64 = wintypes.BOOL(False)
                        if kernel32.IsWow64Process(h, ctypes.byref(wow64)):
                            arch = "x86" if wow64.value else "x64"
                        mem_mb = round(get_process_memory_bytes(h) / (1024 * 1024), 1)
                        buf_len = wintypes.DWORD(1024)
                        buf = ctypes.create_unicode_buffer(buf_len.value)
                        if kernel32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(buf_len)):
                            exe_path = buf.value
                    finally:
                        kernel32.CloseHandle(h)

            results.append(
                {
                    "pid": pid,
                    "name": name,
                    "arch": arch,
                    "memory_mb": mem_mb,
                    "window_titles": win_titles,
                    "exe_path": exe_path,
                }
            )
            ok = kernel32.Process32NextW(snap, ctypes.byref(entry))
    finally:
        kernel32.CloseHandle(snap)

    # Sort windowed processes first, then highest memory usage.
    results.sort(key=lambda r: (0 if r["window_titles"] else 1, -float(r["memory_mb"]), str(r["name"]).lower()))
    return results[: max(1, limit)]


class ProcessHandle:
    """Managed connection to a single target Windows process."""

    def __init__(self, pid: int):
        self.pid = int(pid)
        self.handle: int = 0
        self.access_mode: str = "closed"
        self.name: str = ""
        self.exe_path: str = ""
        self.arch: str = "x64"
        self.ptr_size: int = 8
        self._modules_cache: list[ModuleInfo] = []
        self._modules_by_name: dict[str, ModuleInfo] = {}
        self.open()

    def open(self) -> None:
        h = kernel32.OpenProcess(ACCESS_RW, False, self.pid)
        if h:
            self.handle = int(h)
            self.access_mode = "read_write"
        else:
            rw_err = ctypes.get_last_error()
            h_ro = kernel32.OpenProcess(ACCESS_RO, False, self.pid)
            if h_ro:
                self.handle = int(h_ro)
                self.access_mode = "read_only"
            else:
                err = rw_err or ctypes.get_last_error()
                info = format_winerror(err)
                raise MemoryErrorEx(
                    f"Failed to open PID {self.pid}: {info['message']}",
                    winerror=err,
                    hint=str(info["hint"]),
                )

        wow64 = wintypes.BOOL(False)
        if kernel32.IsWow64Process(self.handle, ctypes.byref(wow64)):
            self.arch = "x86" if wow64.value else "x64"
            self.ptr_size = 4 if wow64.value else 8

        buf_len = wintypes.DWORD(1024)
        buf = ctypes.create_unicode_buffer(buf_len.value)
        if kernel32.QueryFullProcessImageNameW(self.handle, 0, buf, ctypes.byref(buf_len)):
            self.exe_path = buf.value
            self.name = buf.value.replace("/", "\\").rsplit("\\", 1)[-1]
        self.refresh_modules()

    def close(self) -> None:
        if self.handle:
            kernel32.CloseHandle(self.handle)
            self.handle = 0
            self.access_mode = "closed"

    def is_alive(self) -> bool:
        if not self.handle:
            return False
        code = wintypes.DWORD(0)
        if not kernel32.GetExitCodeProcess(self.handle, ctypes.byref(code)):
            return False
        return int(code.value) == STILL_ACTIVE

    def ensure_alive(self) -> None:
        if not self.is_alive():
            raise MemoryErrorEx(f"Target process PID {self.pid} ({self.name}) is no longer running.")

    def refresh_modules(self) -> list[ModuleInfo]:
        mods: list[ModuleInfo] = []
        snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, self.pid)
        if snap and snap != INVALID_HANDLE_VALUE:
            entry = MODULEENTRY32W()
            entry.dwSize = ctypes.sizeof(MODULEENTRY32W)
            try:
                ok = kernel32.Module32FirstW(snap, ctypes.byref(entry))
                while ok:
                    base = int(entry.modBaseAddr or 0)
                    mods.append(
                        ModuleInfo(
                            name=entry.szModule,
                            base=base,
                            size=int(entry.modBaseSize),
                            path=entry.szExePath,
                        )
                    )
                    ok = kernel32.Module32NextW(snap, ctypes.byref(entry))
            finally:
                kernel32.CloseHandle(snap)
        mods.sort(key=lambda m: m.base)
        self._modules_cache = mods
        self._modules_by_name = {m.name.lower(): m for m in mods}
        if not self.name and mods:
            self.name = mods[0].name
        return mods

    @property
    def modules(self) -> list[ModuleInfo]:
        if not self._modules_cache:
            self.refresh_modules()
        return self._modules_cache

    def find_module(self, name: str) -> Optional[ModuleInfo]:
        key = name.strip().lower()
        mod = self._modules_by_name.get(key)
        if mod is not None:
            return mod
        # Retry once without/with extension or refresh snapshot.
        self.refresh_modules()
        if key in self._modules_by_name:
            return self._modules_by_name[key]
        for m in self._modules_cache:
            if m.name.lower() == key or m.name.lower().startswith(key):
                return m
        return None

    def symbolize(self, addr: int) -> str:
        """Convert an absolute address into 'module.exe+0xOFFSET' when inside a module."""
        for m in self._modules_cache:
            if m.base <= addr < m.end:
                return f"{m.name}+0x{addr - m.base:X}"
        return ""

    def format_address_info(self, addr: int) -> dict[str, object]:
        sym = self.symbolize(addr)
        return {
            "address": fmt_addr(addr, self.ptr_size),
            "address_int": addr,
            "symbol": sym,
        }

    def list_regions(
        self,
        writable_only: bool = False,
        executable_only: bool = False,
        include_mapped: bool = True,
        include_image: bool = True,
        include_private: bool = True,
        module_filter: str = "",
        max_region_size: int = 256 * 1024 * 1024,
    ) -> list[MemoryRegion]:
        self.ensure_alive()
        allowed_types = 0
        if include_private:
            allowed_types |= MEM_PRIVATE
        if include_mapped:
            allowed_types |= MEM_MAPPED
        if include_image:
            allowed_types |= MEM_IMAGE

        mod_range: Optional[tuple[int, int]] = None
        if module_filter:
            m = self.find_module(module_filter)
            if m is None:
                raise MemoryErrorEx(f"Module '{module_filter}' not found in PID {self.pid}")
            mod_range = (m.base, m.end)

        max_addr = 0x7FFFFFFF0000 if self.ptr_size == 8 else 0xFFFF0000
        addr = 0
        mbi = MEMORY_BASIC_INFORMATION64()
        mbi_size = ctypes.sizeof(mbi)
        regions: list[MemoryRegion] = []

        while addr < max_addr:
            ret = kernel32.VirtualQueryEx(
                self.handle,
                ctypes.c_void_p(addr),
                ctypes.byref(mbi),
                mbi_size,
            )
            if ret == 0:
                break
            base = int(mbi.BaseAddress)
            size = int(mbi.RegionSize)
            if size <= 0:
                break
            nxt = base + size
            reg = MemoryRegion(
                base=base,
                size=size,
                protect=int(mbi.Protect),
                mtype=int(mbi.Type),
                alloc_base=int(mbi.AllocationBase),
                state=int(mbi.State),
            )
            if reg.readable and (reg.mtype & allowed_types) and size <= max_region_size:
                if writable_only and not reg.writable:
                    addr = nxt
                    continue
                if executable_only and not reg.executable:
                    addr = nxt
                    continue
                if mod_range is not None:
                    if reg.end <= mod_range[0] or reg.base >= mod_range[1]:
                        addr = nxt
                        continue
                regions.append(reg)
            if nxt <= addr:
                break
            addr = nxt

        return regions

    def read_bytes(self, addr: int, size: int, allow_partial: bool = False) -> bytes:
        if size <= 0:
            return b""
        buf = ctypes.create_string_buffer(size)
        n_read = ctypes.c_size_t(0)
        ok = kernel32.ReadProcessMemory(
            self.handle,
            ctypes.c_void_p(addr),
            buf,
            size,
            ctypes.byref(n_read),
        )
        got = int(n_read.value)
        if not ok:
            err = ctypes.get_last_error()
            if allow_partial and got > 0:
                return buf.raw[:got]
            info = format_winerror(err)
            raise MemoryErrorEx(
                f"ReadProcessMemory failed at {fmt_addr(addr, self.ptr_size)} ({size} bytes): {info['message']}",
                winerror=err,
                hint=str(info["hint"]),
            )
        return buf.raw[:got]

    def read_bytes_safe(self, addr: int, size: int) -> Optional[bytes]:
        if size <= 0 or addr <= 0:
            return None
        buf = ctypes.create_string_buffer(size)
        n_read = ctypes.c_size_t(0)
        ok = kernel32.ReadProcessMemory(
            self.handle,
            ctypes.c_void_p(addr),
            buf,
            size,
            ctypes.byref(n_read),
        )
        if not ok or int(n_read.value) < size:
            return None
        return buf.raw[:size]

    def read_ptr(self, addr: int) -> int:
        raw = self.read_bytes(addr, self.ptr_size)
        return int.from_bytes(raw, "little", signed=False)

    def write_bytes(self, addr: int, data: bytes, unprotect: bool = False) -> int:
        if self.access_mode != "read_write":
            raise MemoryErrorEx(
                f"Process PID {self.pid} is attached in {self.access_mode} mode; cannot write memory.",
                winerror=5,
                hint="Relaunch with sufficient privileges for write access.",
            )
        if not data:
            return 0
        size = len(data)
        old_prot = wintypes.DWORD(0)
        changed_prot = False
        try:
            if unprotect:
                if kernel32.VirtualProtectEx(
                    self.handle,
                    ctypes.c_void_p(addr),
                    size,
                    PAGE_EXECUTE_READWRITE,
                    ctypes.byref(old_prot),
                ):
                    changed_prot = True

            n_written = ctypes.c_size_t(0)
            ok = kernel32.WriteProcessMemory(
                self.handle,
                ctypes.c_void_p(addr),
                data,
                size,
                ctypes.byref(n_written),
            )
            if not ok or int(n_written.value) != size:
                err = ctypes.get_last_error()
                info = format_winerror(err)
                hint = str(info["hint"])
                if not unprotect and err in (5, 299, 998):
                    hint = (hint + " If targeting a read-only/code page, retry with unprotect=True.").strip()
                raise MemoryErrorEx(
                    f"WriteProcessMemory failed at {fmt_addr(addr, self.ptr_size)} ({size} bytes): {info['message']}",
                    winerror=err,
                    hint=hint,
                )
            return int(n_written.value)
        finally:
            if changed_prot:
                dummy = wintypes.DWORD(0)
                kernel32.VirtualProtectEx(
                    self.handle,
                    ctypes.c_void_p(addr),
                    size,
                    old_prot.value,
                    ctypes.byref(dummy),
                )

    def resolve_base_expr(self, expr: str) -> int:
        """Resolve 'game.exe+0x1234', 'game.exe-0x10', or '0x7FF6...'."""
        s = expr.strip()
        # Handle module+offset or module-offset
        if "+" in s:
            left, right = s.split("+", 1)
            mod = self.find_module(left.strip())
            if mod is not None:
                return mod.base + parse_int_auto(right)
            return parse_int_auto(left) + parse_int_auto(right)
        if "-" in s and not s.startswith("-"):
            left, right = s.rsplit("-", 1)
            mod = self.find_module(left.strip())
            if mod is not None:
                return mod.base - parse_int_auto(right)
        # Bare module name
        if any(ch.isalpha() for ch in s) and not s.lower().startswith("0x"):
            mod = self.find_module(s)
            if mod is not None:
                return mod.base
            raise MemoryErrorEx(f"Cannot resolve module or address expression: '{expr}'")
        return parse_int_auto(s)

    def resolve_address_expr(self, expr: str) -> tuple[int, list[dict[str, object]]]:
        """Resolve a direct address OR pointer chain expression with full step trace."""
        base_expr, offsets = parse_pointer_expression(expr)
        base_addr = self.resolve_base_expr(base_expr)
        steps: list[dict[str, object]] = [
            {
                "step": 0,
                "expr": base_expr,
                "address": fmt_addr(base_addr, self.ptr_size),
                "symbol": self.symbolize(base_addr),
            }
        ]
        cur = base_addr
        for idx, off in enumerate(offsets, start=1):
            ptr_val = self.read_ptr(cur)
            if ptr_val == 0:
                raise MemoryErrorEx(
                    f"Null pointer encountered at step {idx} reading {fmt_addr(cur, self.ptr_size)} "
                    f"while resolving '{expr}'"
                )
            nxt = ptr_val + off
            steps.append(
                {
                    "step": idx,
                    "deref_from": fmt_addr(cur, self.ptr_size),
                    "pointer_value": fmt_addr(ptr_val, self.ptr_size),
                    "offset": f"{'+' if off >= 0 else '-'}0x{abs(off):X}",
                    "address": fmt_addr(nxt, self.ptr_size),
                    "symbol": self.symbolize(nxt),
                }
            )
            cur = nxt
        return cur, steps

    def info_dict(self) -> dict[str, object]:
        return {
            "pid": self.pid,
            "name": self.name,
            "arch": self.arch,
            "ptr_size": self.ptr_size,
            "access_mode": self.access_mode,
            "alive": self.is_alive(),
            "exe_path": self.exe_path,
            "module_count": len(self._modules_cache),
            "main_module": self._modules_cache[0].to_dict(self.ptr_size) if self._modules_cache else None,
        }


def resolve_pid(pid: Optional[int] = None, process_name: str = "") -> int:
    if pid is not None and pid > 0:
        return int(pid)
    if process_name:
        matches = list_processes(name_filter=process_name, limit=20)
        if not matches:
            raise MemoryErrorEx(f"No running process matched '{process_name}'")
        exact = [m for m in matches if str(m["name"]).lower() == process_name.lower()]
        if len(exact) == 1:
            return int(exact[0]["pid"])
        if len(matches) == 1:
            return int(matches[0]["pid"])
        summary = ", ".join(f"{m['name']} (PID {m['pid']})" for m in matches[:5])
        raise MemoryErrorEx(
            f"Multiple processes matched '{process_name}': {summary}. Please specify exact pid."
        )
    raise MemoryErrorEx("Provide either pid or process_name.")
