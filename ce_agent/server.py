"""Zero-dependency MCP stdio server (JSON-RPC 2.0) for ce-agent."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
import traceback
from typing import Any, Callable

from . import __version__
from .engine import CEEngine
from .process import MemoryErrorEx

APP_URI = "ui://ce-agent/panel.html"
APP_MIME = "text/html;profile=mcp-app"
PANEL_META = {
    "ui": {"resourceUri": APP_URI},
    "com.google.antigravity/ui": {
        "entrypoints": [
            {"type": "aux_pane", "title": "CE-Agent", "hideFloatingComposer": True},
            {"type": "global", "title": "CE-Agent"},
        ]
    },
}
APP_ONLY_META = {"ui": {"visibility": ["app"]}}


def _load_panel_html() -> str:
    override = os.environ.get("CE_AGENT_PANEL_HTML", "").strip()
    html_path = Path(override) if override else Path(__file__).with_name("panel.html")
    if not html_path.exists():
        raise FileNotFoundError(f"Sidebar HTML bundle not found at {html_path}")
    return html_path.read_text(encoding="utf-8")


def _build_dashboard_snapshot(
    engine: CEEngine,
    session_id: str = "default",
    offset: int = 0,
    limit: int = 20,
    module_only: bool = False,
    changed_only: bool = False,
) -> dict[str, object]:
    st = engine.status()
    procs_res = engine.list_processes(only_with_windows=True, limit=60)
    mods: list[dict[str, object]] = []
    scan_results: dict[str, object] | None = None
    if st.get("attached"):
        try:
            mods = list(engine.list_modules(limit=120).get("modules", []))
        except Exception:
            mods = []
        try:
            scan_results = engine.get_results(
                session_id=session_id,
                offset=offset,
                limit=limit,
                module_only=module_only,
                changed_only=changed_only,
            )
        except Exception:
            scan_results = None
    tables = engine.table(action="list")
    return {
        "ok": True,
        "status": st,
        "processes": procs_res.get("processes", []),
        "modules": mods,
        "scan_results": scan_results,
        "tables": tables,
    }


def _obj_schema(properties: dict[str, Any], required: list[str] | None = None) -> dict[str, Any]:
    s: dict[str, Any] = {"type": "object", "properties": properties, "additionalProperties": False}
    if required:
        s["required"] = required
    return s


TOOLS_DEF: list[dict[str, Any]] = [
    {
        "name": "ce_status",
        "description": "Show ce-agent server status, admin privileges, attached process, scan sessions, freeze list, and undo count.",
        "inputSchema": _obj_schema({}),
    },
    {
        "name": "ce_open_panel",
        "description": "Open or refresh the interactive CE-Agent tactical sidebar panel in the Antigravity side pane (scan, process picker, hex dump, pointer chains, freeze list, cheat tables).",
        "inputSchema": _obj_schema(
            {
                "session_id": {"type": "string", "description": "Optional scan session slot to display (default 'default')."},
            }
        ),
        "_meta": PANEL_META,
    },
    {
        "name": "ce_app_dashboard",
        "description": "App-only snapshot loader returning combined status, windowed processes, modules, scan results, and cheat tables.",
        "inputSchema": _obj_schema(
            {
                "session_id": {"type": "string"},
                "offset": {"type": "integer"},
                "limit": {"type": "integer"},
                "module_only": {"type": "boolean"},
                "changed_only": {"type": "boolean"},
            }
        ),
        "_meta": APP_ONLY_META,
    },
    {
        "name": "ce_list_processes",
        "description": "List running Windows processes (sorted with visible window apps first) with PID, arch (x86/x64), memory MB, and window titles.",
        "inputSchema": _obj_schema(
            {
                "name_filter": {"type": "string", "description": "Case-insensitive substring match against process name or window title."},
                "only_with_windows": {"type": "boolean", "description": "Return only processes with visible top-level windows."},
                "limit": {"type": "integer", "description": "Max processes to return (default 80)."},
            }
        ),
    },
    {
        "name": "ce_attach",
        "description": "Attach to a target process by pid or unique process_name. Falls back to read_only mode if write access is denied.",
        "inputSchema": _obj_schema(
            {
                "pid": {"type": "integer", "description": "Target process ID."},
                "process_name": {"type": "string", "description": "Process executable name (e.g. 'game.exe')."},
            }
        ),
    },
    {
        "name": "ce_detach",
        "description": "Detach from the currently attached target process.",
        "inputSchema": _obj_schema(
            {
                "clear_freeze": {"type": "boolean", "description": "Also clear all active freeze entries."},
            }
        ),
    },
    {
        "name": "ce_list_modules",
        "description": "List loaded executable/DLL modules in the attached process with base addresses and sizes.",
        "inputSchema": _obj_schema(
            {
                "name_filter": {"type": "string", "description": "Filter by module name or path."},
                "limit": {"type": "integer", "description": "Max modules to return (default 100)."},
            }
        ),
    },
    {
        "name": "ce_list_regions",
        "description": "Enumerate committed readable memory regions in the attached process.",
        "inputSchema": _obj_schema(
            {
                "writable_only": {"type": "boolean", "description": "Only writable pages (default false)."},
                "executable_only": {"type": "boolean", "description": "Only executable pages (default false)."},
                "module_filter": {"type": "string", "description": "Restrict to regions overlapping this module name."},
                "limit": {"type": "integer", "description": "Max regions to return (default 100)."},
            }
        ),
    },
    {
        "name": "ce_first_scan",
        "description": (
            "Start a new Cheat Engine-style memory scan. Supports exact, range, approx, unknown_initial (snapshot), "
            "greater_than, less_than, plus AoB wildcard patterns ('48 8B ?? 05'), strings (string_ascii/utf8/utf16), "
            "and all_numeric (int32+int64+float+double). Results persist on disk and return an immediate preview."
        ),
        "inputSchema": _obj_schema(
            {
                "value": {"description": "Target value (number, string, or AoB hex pattern like 'DE AD ?? EF'). Omit for unknown_initial."},
                "value_max": {"description": "Upper bound when mode='range'."},
                "value_type": {
                    "type": "string",
                    "description": "int8/uint8/int16/uint16/int32/uint32/int64/uint64/float/double/string_ascii/string_utf8/string_utf16/aob/bytes/all_numeric.",
                },
                "mode": {
                    "type": "string",
                    "description": "exact | range | approx | unknown_initial | greater_than | less_than.",
                },
                "epsilon": {"type": "number", "description": "Float/double match tolerance (default 0.01)."},
                "alignment": {"type": "integer", "description": "Address alignment step in bytes (0=auto, 1=unaligned)."},
                "writable_only": {"type": "boolean", "description": "Scan writable memory only (defaults true for numeric, false for AoB/string)."},
                "include_image": {"type": "boolean", "description": "Include MEM_IMAGE module pages (default true)."},
                "include_private": {"type": "boolean", "description": "Include MEM_PRIVATE heap/stack pages (default true)."},
                "include_mapped": {"type": "boolean", "description": "Include MEM_MAPPED pages (default true)."},
                "module_filter": {"type": "string", "description": "Limit scan to a specific module name."},
                "start_addr": {"description": "Optional start address (hex string like '0x1000' or integer)."},
                "end_addr": {"description": "Optional end address (hex string or integer)."},
                "case_sensitive": {"type": "boolean", "description": "Case-sensitive string search (default false)."},
                "max_results": {"type": "integer", "description": "Cap stored candidate count (default 2000000)."},
                "max_snapshot_mb": {"type": "integer", "description": "Max MB captured for unknown_initial (default 512)."},
                "session_id": {"type": "string", "description": "Named scan slot (default 'default')."},
                "preview_limit": {"type": "integer", "description": "Preview rows returned immediately (default 20)."},
            }
        ),
    },
    {
        "name": "ce_next_scan",
        "description": (
            "Narrow an existing scan session (or unknown_initial snapshot) using exact, approx, range, changed, "
            "unchanged, increased, decreased, increased_by, decreased_by, not_equal, greater_than, or less_than."
        ),
        "inputSchema": _obj_schema(
            {
                "mode": {"type": "string", "description": "Comparison mode (default 'exact')."},
                "value": {"description": "Target value or delta (for exact/approx/range/increased_by/decreased_by/etc.)."},
                "value_max": {"description": "Upper bound when mode='range'."},
                "epsilon": {"type": "number", "description": "Float/double comparison tolerance."},
                "max_results": {"type": "integer", "description": "Cap retained candidates."},
                "session_id": {"type": "string", "description": "Scan session slot (default 'default')."},
                "preview_limit": {"type": "integer", "description": "Preview rows returned immediately (default 20)."},
            }
        ),
    },
    {
        "name": "ce_undo_scan",
        "description": "Restore the scan session to its state before the last ce_next_scan.",
        "inputSchema": _obj_schema({"session_id": {"type": "string"}}),
    },
    {
        "name": "ce_get_results",
        "description": "Fetch paginated scan candidates enriched with live values, previous values, deltas, and module+offset symbols.",
        "inputSchema": _obj_schema(
            {
                "session_id": {"type": "string"},
                "offset": {"type": "integer"},
                "limit": {"type": "integer"},
                "module_only": {"type": "boolean"},
                "changed_only": {"type": "boolean"},
                "sort_by": {"type": "string", "description": "address | symbol_first | changed_first"},
            }
        ),
    },
    {
        "name": "ce_scan_sessions",
        "description": "List or clear persisted disk-backed scan sessions.",
        "inputSchema": _obj_schema(
            {
                "action": {"type": "string", "enum": ["list", "clear"]},
                "session_id": {"type": "string"},
            }
        ),
    },
    {
        "name": "ce_read",
        "description": "Read one or multiple addresses or pointer chains (supports '0xADDR', 'mod.exe+0x10', 'mod.exe+0x10->0x8->0x20', '[[mod.exe+0x10]+0x8]').",
        "inputSchema": _obj_schema(
            {
                "addresses": {"type": "array", "items": {"type": "string"}, "description": "List of address/pointer expressions."},
                "value_type": {"type": "string", "description": "Value type (default 'int32')."},
                "length": {"type": "integer", "description": "Byte length override for string/bytes reads."},
            },
            required=["addresses"],
        ),
    },
    {
        "name": "ce_write",
        "description": "Write a typed value to an address or pointer chain with automatic undo backup and post-write readback verification.",
        "inputSchema": _obj_schema(
            {
                "address": {"type": "string", "description": "Address or pointer chain expression."},
                "value": {"description": "New value to write."},
                "value_type": {"type": "string", "description": "Value type (default 'int32')."},
                "unprotect": {"type": "boolean", "description": "Temporarily make read-only/code pages writable and restore protection afterward."},
                "verify_delay_ms": {"type": "integer", "description": "Optional delay (ms) before readback to catch tick-driven overwrites."},
                "null_terminate": {"type": "boolean", "description": "Append null terminator for string writes."},
                "label": {"type": "string", "description": "Human-readable note stored in undo log."},
            },
            required=["address", "value"],
        ),
    },
    {
        "name": "ce_batch_write",
        "description": "Write multiple {address, value, type, label} entries in one call with per-entry backup and verification.",
        "inputSchema": _obj_schema(
            {
                "items": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "address": {"type": "string"},
                            "value": {},
                            "type": {"type": "string"},
                            "label": {"type": "string"},
                            "unprotect": {"type": "boolean"},
                            "null_terminate": {"type": "boolean"},
                        },
                        "required": ["address", "value"],
                    },
                },
                "unprotect": {"type": "boolean"},
                "verify_delay_ms": {"type": "integer"},
            },
            required=["items"],
        ),
    },
    {
        "name": "ce_undo_write",
        "description": "Restore original bytes for the most recent memory write(s) in the attached process and verify readback.",
        "inputSchema": _obj_schema(
            {
                "count": {"type": "integer", "description": "Number of recent writes to undo (default 1)."},
                "unprotect": {"type": "boolean", "description": "Allow restoring protected pages (default true)."},
            }
        ),
    },
    {
        "name": "ce_hexdump",
        "description": "Render a CE-style memory viewer hex + ASCII dump with decoded int32/float/pointer-symbol annotations.",
        "inputSchema": _obj_schema(
            {
                "address": {"type": "string"},
                "length": {"type": "integer", "description": "Bytes to read (default 128, max 4096)."},
                "width": {"type": "integer", "description": "8 or 16 bytes per row (default 16)."},
                "show_types": {"type": "boolean"},
            },
            required=["address"],
        ),
    },
    {
        "name": "ce_inspect_candidates",
        "description": "Dissect surrounding struct memory around scan candidates (or explicit addresses) and rank them by static module, alignment, mutation, and neighbor clues.",
        "inputSchema": _obj_schema(
            {
                "session_id": {"type": "string"},
                "addresses": {"type": "array", "items": {"type": "string"}},
                "limit": {"type": "integer"},
                "window_bytes": {"type": "integer"},
            }
        ),
    },
    {
        "name": "ce_watch",
        "description": "Sample one or more addresses/pointer chains over time to observe live changes, min/max, deltas, and mutation counts.",
        "inputSchema": _obj_schema(
            {
                "addresses": {"type": "array", "items": {"type": "string"}},
                "value_type": {"type": "string"},
                "duration_ms": {"type": "integer", "description": "Total sampling window ms (default 2000, max 30000)."},
                "interval_ms": {"type": "integer", "description": "Sampling period ms (default 100)."},
            },
            required=["addresses"],
        ),
    },
    {
        "name": "ce_pointer_resolve",
        "description": "Resolve one or more pointer chain expressions step-by-step and return trace + final value.",
        "inputSchema": _obj_schema(
            {
                "expressions": {"type": "array", "items": {"type": "string"}},
                "value_type": {"type": "string"},
                "read_len": {"type": "integer"},
            },
            required=["expressions"],
        ),
    },
    {
        "name": "ce_pointer_scan",
        "description": "Reverse BFS pointer scanner that discovers verified static module+offset pointer chains leading to target.",
        "inputSchema": _obj_schema(
            {
                "target": {"type": "string", "description": "Target address or expression."},
                "max_depth": {"type": "integer", "description": "Max pointer indirection depth (1-4, default 2)."},
                "max_offset": {"type": "integer", "description": "Max struct offset per hop in bytes (default 1024)."},
                "static_modules": {"type": "array", "items": {"type": "string"}, "description": "Optional module names allowed as static roots."},
                "extra_roots": {"type": "array", "items": {"type": "string"}, "description": "Optional known root pointer addresses."},
                "max_results": {"type": "integer", "description": "Max chains to return (default 25)."},
                "max_total_mb": {"type": "integer", "description": "Memory cap indexed in MB (default 256)."},
                "timeout_s": {"type": "number", "description": "Search timeout seconds (default 15)."},
            },
            required=["target"],
        ),
    },
    {
        "name": "ce_freeze",
        "description": "Manage background value freezing (pinning values every interval_ms while the attached process is alive).",
        "inputSchema": _obj_schema(
            {
                "action": {"type": "string", "enum": ["add", "list", "remove", "clear"]},
                "address": {"type": "string"},
                "value": {},
                "value_type": {"type": "string"},
                "interval_ms": {"type": "integer"},
                "unprotect": {"type": "boolean"},
                "label": {"type": "string"},
                "freeze_id": {"type": "string"},
            },
            required=["action"],
        ),
    },
    {
        "name": "ce_snapshot",
        "description": "Save a named memory region snapshot and diff it later to pinpoint exact changed offsets inside a struct/buffer.",
        "inputSchema": _obj_schema(
            {
                "action": {"type": "string", "enum": ["save", "diff"]},
                "name": {"type": "string"},
                "address": {"type": "string"},
                "length": {"type": "integer"},
                "value_type": {"type": "string"},
                "max_diffs": {"type": "integer"},
            },
            required=["action"],
        ),
    },
    {
        "name": "ce_table",
        "description": "Save, load (with live readback if attached), list, or apply reusable cheat tables (.json or basic Cheat Engine .CT XML).",
        "inputSchema": _obj_schema(
            {
                "action": {"type": "string", "enum": ["list", "save", "load", "apply"]},
                "name": {"type": "string", "description": "Table name or absolute path (.json or .CT)."},
                "entries": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "name": {"type": "string"},
                            "address": {"type": "string"},
                            "type": {"type": "string"},
                            "value": {},
                            "frozen": {"type": "boolean"},
                            "description": {"type": "string"},
                        },
                        "required": ["address"],
                    },
                },
                "notes": {"type": "string"},
                "unprotect": {"type": "boolean"},
                "apply_freeze": {"type": "boolean"},
            },
            required=["action"],
        ),
    },
]


def _build_handlers(engine: CEEngine) -> dict[str, Callable[[dict[str, Any]], dict[str, object]]]:
    return {
        "ce_status": lambda a: engine.status(),
        "ce_open_panel": lambda a: _build_dashboard_snapshot(
            engine,
            session_id=str(a.get("session_id") or "default"),
        ),
        "ce_app_dashboard": lambda a: _build_dashboard_snapshot(
            engine,
            session_id=str(a.get("session_id") or "default"),
            offset=int(a.get("offset", 0)),
            limit=int(a.get("limit", 20)),
            module_only=bool(a.get("module_only", False)),
            changed_only=bool(a.get("changed_only", False)),
        ),
        "ce_list_processes": lambda a: engine.list_processes(
            name_filter=a.get("name_filter", ""),
            only_with_windows=bool(a.get("only_with_windows", False)),
            limit=int(a.get("limit", 80)),
        ),
        "ce_attach": lambda a: engine.attach(
            pid=a.get("pid"),
            process_name=a.get("process_name", ""),
        ),
        "ce_detach": lambda a: engine.detach(clear_freeze=bool(a.get("clear_freeze", False))),
        "ce_list_modules": lambda a: engine.list_modules(
            name_filter=a.get("name_filter", ""),
            limit=int(a.get("limit", 100)),
        ),
        "ce_list_regions": lambda a: engine.list_regions(
            writable_only=bool(a.get("writable_only", False)),
            executable_only=bool(a.get("executable_only", False)),
            module_filter=a.get("module_filter", ""),
            limit=int(a.get("limit", 100)),
        ),
        "ce_first_scan": lambda a: engine.first_scan(**a),
        "ce_next_scan": lambda a: engine.next_scan(**a),
        "ce_undo_scan": lambda a: engine.undo_scan(session_id=a.get("session_id", "default")),
        "ce_get_results": lambda a: engine.get_results(**a),
        "ce_scan_sessions": lambda a: engine.scan_sessions(
            action=a.get("action", "list"),
            session_id=a.get("session_id", "default"),
        ),
        "ce_read": lambda a: engine.read(
            addresses=list(a.get("addresses", [])),
            value_type=a.get("value_type", "int32"),
            length=int(a.get("length", 0)),
        ),
        "ce_write": lambda a: engine.write(**a),
        "ce_batch_write": lambda a: engine.batch_write(**a),
        "ce_undo_write": lambda a: engine.undo_write(
            count=int(a.get("count", 1)),
            unprotect=bool(a.get("unprotect", True)),
        ),
        "ce_hexdump": lambda a: engine.hexdump(
            address=a["address"],
            length=int(a.get("length", 128)),
            width=int(a.get("width", 16)),
            show_types=bool(a.get("show_types", True)),
        ),
        "ce_inspect_candidates": lambda a: engine.inspect_candidates(**a),
        "ce_watch": lambda a: engine.watch(**a),
        "ce_pointer_resolve": lambda a: engine.pointer_resolve(
            expressions=list(a.get("expressions", [])),
            value_type=a.get("value_type", "int32"),
            read_len=int(a.get("read_len", 0)),
        ),
        "ce_pointer_scan": lambda a: engine.pointer_scan(**a),
        "ce_freeze": lambda a: engine.freeze(**a),
        "ce_snapshot": lambda a: engine.snapshot(**a),
        "ce_table": lambda a: engine.table(**a),
    }


def _send_json(msg: dict[str, Any]) -> None:
    line = json.dumps(msg, ensure_ascii=False, separators=(",", ":"))
    sys.stdout.write(line + "\n")
    sys.stdout.flush()


def _format_tool_result(data: dict[str, object], is_error: bool = False) -> dict[str, Any]:
    text = json.dumps(data, ensure_ascii=False, indent=2)
    return {
        "content": [{"type": "text", "text": text}],
        "structuredContent": data,
        "isError": is_error,
    }


def run_stdio_server(data_dir: str | None = None) -> int:
    # Ensure binary-safe UTF-8 stdio framing on Windows
    if hasattr(sys.stdin, "reconfigure"):
        sys.stdin.reconfigure(encoding="utf-8")
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    engine = CEEngine(data_dir=data_dir, auto_reattach=False)
    handlers = _build_handlers(engine)

    try:
        for raw_line in sys.stdin:
            line = raw_line.strip()
            if not line:
                continue
            req_id: Any = None
            try:
                req = json.loads(line)
                if not isinstance(req, dict):
                    continue
                req_id = req.get("id")
                method = req.get("method", "")
                params = req.get("params") or {}

                # Notifications have no id and expect no response.
                if req_id is None:
                    continue

                if method == "initialize":
                    client_proto = str(params.get("protocolVersion") or "2024-11-05")
                    supported = {"2024-11-05", "2025-03-26", "2025-06-18"}
                    proto = client_proto if client_proto in supported else "2024-11-05"
                    _send_json(
                        {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "result": {
                                "protocolVersion": proto,
                                "capabilities": {
                                    "tools": {"listChanged": False},
                                    "resources": {"listChanged": False},
                                },
                                "serverInfo": {
                                    "name": "ce-agent",
                                    "version": __version__,
                                },
                            },
                        }
                    )
                elif method == "ping":
                    _send_json({"jsonrpc": "2.0", "id": req_id, "result": {}})
                elif method == "tools/list":
                    _send_json({"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS_DEF}})
                elif method == "resources/list":
                    _send_json(
                        {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "result": {
                                "resources": [
                                    {
                                        "uri": APP_URI,
                                        "name": "CE-Agent Sidebar",
                                        "description": "Interactive tactical memory scanner, hex viewer, pointer scanner, freezer, and cheat table panel.",
                                        "mimeType": APP_MIME,
                                        "_meta": {"ui": {"prefersBorder": False}},
                                    }
                                ]
                            },
                        }
                    )
                elif method == "resources/read":
                    uri = str(params.get("uri", ""))
                    if uri != APP_URI:
                        _send_json(
                            {
                                "jsonrpc": "2.0",
                                "id": req_id,
                                "error": {"code": -32002, "message": f"Resource not found: {uri}"},
                            }
                        )
                    else:
                        try:
                            html_text = _load_panel_html()
                            _send_json(
                                {
                                    "jsonrpc": "2.0",
                                    "id": req_id,
                                    "result": {
                                        "contents": [
                                            {
                                                "uri": APP_URI,
                                                "mimeType": APP_MIME,
                                                "text": html_text,
                                                "_meta": {"ui": {"prefersBorder": False}},
                                            }
                                        ]
                                    },
                                }
                            )
                        except Exception as exc:
                            _send_json(
                                {
                                    "jsonrpc": "2.0",
                                    "id": req_id,
                                    "error": {"code": -32603, "message": f"Failed to load panel UI: {exc}"},
                                }
                            )
                elif method == "prompts/list":
                    _send_json({"jsonrpc": "2.0", "id": req_id, "result": {"prompts": []}})
                elif method == "tools/call":
                    tool_name = str(params.get("name", ""))
                    args = params.get("arguments") or {}
                    handler = handlers.get(tool_name)
                    if handler is None:
                        _send_json(
                            {
                                "jsonrpc": "2.0",
                                "id": req_id,
                                "result": _format_tool_result(
                                    {"ok": False, "error": f"Unknown tool '{tool_name}'"},
                                    is_error=True,
                                ),
                            }
                        )
                        continue
                    try:
                        res = handler(args)
                        is_err = not bool(res.get("ok", True))
                        _send_json(
                            {
                                "jsonrpc": "2.0",
                                "id": req_id,
                                "result": _format_tool_result(res, is_error=is_err),
                            }
                        )
                    except MemoryErrorEx as exc:
                        _send_json(
                            {
                                "jsonrpc": "2.0",
                                "id": req_id,
                                "result": _format_tool_result(exc.to_dict(), is_error=True),
                            }
                        )
                    except (ValueError, TypeError, KeyError) as exc:
                        _send_json(
                            {
                                "jsonrpc": "2.0",
                                "id": req_id,
                                "result": _format_tool_result(
                                    {"ok": False, "error": f"{type(exc).__name__}: {exc}"},
                                    is_error=True,
                                ),
                            }
                        )
                    except Exception as exc:
                        sys.stderr.write(traceback.format_exc() + "\n")
                        sys.stderr.flush()
                        _send_json(
                            {
                                "jsonrpc": "2.0",
                                "id": req_id,
                                "result": _format_tool_result(
                                    {"ok": False, "error": f"Internal error: {exc}"},
                                    is_error=True,
                                ),
                            }
                        )
                else:
                    _send_json(
                        {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "error": {"code": -32601, "message": f"Method not found: {method}"},
                        }
                    )
            except json.JSONDecodeError as exc:
                _send_json(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32700, "message": f"Parse error: {exc}"},
                    }
                )
    finally:
        engine.close()
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="ce-agent MCP stdio server")
    parser.add_argument("--data-dir", default=None, help="Directory for sessions, undo log, freeze list, and cheat tables")
    args = parser.parse_args()
    return run_stdio_server(data_dir=args.data_dir)


if __name__ == "__main__":
    raise SystemExit(main())
