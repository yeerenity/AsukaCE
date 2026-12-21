"""Command-line interface mirroring the ce-agent MCP server tools."""

from __future__ import annotations

import argparse
import json
import sys
import time
from typing import Any

from .engine import CEEngine
from .process import MemoryErrorEx


def _coerce_value(raw: str | None) -> Any:
    if raw is None:
        return None
    return raw


def _print_json(data: dict[str, object]) -> None:
    print(json.dumps(data, ensure_ascii=False, indent=2))


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    parser = argparse.ArgumentParser(prog="ce-agent", description="Agent-native Cheat Engine CLI")
    parser.add_argument("--data-dir", default=None, help="Override state/session directory")
    parser.add_argument("--pid", type=int, default=None, help="Target PID (overrides remembered attached PID)")
    parser.add_argument("--process", dest="process_name", default="", help="Target process name")

    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("status")

    p_ps = sub.add_parser("ps")
    p_ps.add_argument("filter", nargs="?", default="")
    p_ps.add_argument("--windows", action="store_true")
    p_ps.add_argument("--limit", type=int, default=50)

    p_att = sub.add_parser("attach")
    p_att.add_argument("target", nargs="?", default="")

    p_det = sub.add_parser("detach")
    p_det.add_argument("--clear-freeze", action="store_true")

    p_mods = sub.add_parser("modules")
    p_mods.add_argument("--filter", default="")
    p_mods.add_argument("--limit", type=int, default=100)

    p_regs = sub.add_parser("regions")
    p_regs.add_argument("--writable", action="store_true")
    p_regs.add_argument("--executable", action="store_true")
    p_regs.add_argument("--module", default="")
    p_regs.add_argument("--limit", type=int, default=100)

    p_scan = sub.add_parser("scan")
    p_scan.add_argument("value", nargs="?", default=None)
    p_scan.add_argument("--max", dest="value_max", default=None)
    p_scan.add_argument("-t", "--type", dest="value_type", default="int32")
    p_scan.add_argument("-m", "--mode", default="exact")
    p_scan.add_argument("--epsilon", type=float, default=0.01)
    p_scan.add_argument("--align", type=int, default=0)
    p_scan.add_argument("--all-pages", action="store_true", help="Include read-only pages")
    p_scan.add_argument("--module", default="")
    p_scan.add_argument("--start", default=None)
    p_scan.add_argument("--end", default=None)
    p_scan.add_argument("--case-sensitive", action="store_true")
    p_scan.add_argument("--session", default="default")
    p_scan.add_argument("--preview", type=int, default=20)

    p_next = sub.add_parser("next")
    p_next.add_argument("mode_or_value", nargs="?", default="exact")
    p_next.add_argument("value", nargs="?", default=None)
    p_next.add_argument("--max", dest="value_max", default=None)
    p_next.add_argument("--epsilon", type=float, default=None)
    p_next.add_argument("--session", default="default")
    p_next.add_argument("--preview", type=int, default=20)

    p_uscan = sub.add_parser("undo-scan")
    p_uscan.add_argument("--session", default="default")

    p_res = sub.add_parser("results")
    p_res.add_argument("--session", default="default")
    p_res.add_argument("--offset", type=int, default=0)
    p_res.add_argument("--limit", type=int, default=50)
    p_res.add_argument("--module-only", action="store_true")
    p_res.add_argument("--changed-only", action="store_true")
    p_res.add_argument("--sort", default="address")

    p_read = sub.add_parser("read")
    p_read.add_argument("addresses", nargs="+")
    p_read.add_argument("-t", "--type", dest="value_type", default="int32")
    p_read.add_argument("--length", type=int, default=0)

    p_write = sub.add_parser("write")
    p_write.add_argument("address")
    p_write.add_argument("value")
    p_write.add_argument("-t", "--type", dest="value_type", default="int32")
    p_write.add_argument("--unprotect", action="store_true")
    p_write.add_argument("--delay", type=int, default=0)
    p_write.add_argument("--null-terminate", action="store_true")
    p_write.add_argument("--label", default="")

    p_undo = sub.add_parser("undo")
    p_undo.add_argument("--count", type=int, default=1)

    p_hex = sub.add_parser("hexdump")
    p_hex.add_argument("address")
    p_hex.add_argument("--length", type=int, default=128)
    p_hex.add_argument("--width", type=int, default=16)

    p_ins = sub.add_parser("inspect")
    p_ins.add_argument("addresses", nargs="*")
    p_ins.add_argument("--session", default="default")
    p_ins.add_argument("--limit", type=int, default=12)
    p_ins.add_argument("--window", type=int, default=32)

    p_watch = sub.add_parser("watch")
    p_watch.add_argument("addresses", nargs="+")
    p_watch.add_argument("-t", "--type", dest="value_type", default="int32")
    p_watch.add_argument("--duration", type=int, default=2000)
    p_watch.add_argument("--interval", type=int, default=100)

    p_pres = sub.add_parser("ptr-resolve")
    p_pres.add_argument("expressions", nargs="+")
    p_pres.add_argument("-t", "--type", dest="value_type", default="int32")

    p_pscan = sub.add_parser("ptr-scan")
    p_pscan.add_argument("target")
    p_pscan.add_argument("--depth", type=int, default=2)
    p_pscan.add_argument("--max-offset", type=lambda x: int(x, 0), default=0x400)
    p_pscan.add_argument("--root", action="append", default=[])
    p_pscan.add_argument("--module", action="append", default=[])
    p_pscan.add_argument("--limit", type=int, default=25)
    p_pscan.add_argument("--timeout", type=float, default=15.0)

    p_frz = sub.add_parser("freeze")
    p_frz.add_argument("action", choices=["add", "list", "remove", "clear", "run"])
    p_frz.add_argument("--address", default="")
    p_frz.add_argument("--value", default=None)
    p_frz.add_argument("-t", "--type", dest="value_type", default="int32")
    p_frz.add_argument("--interval", type=int, default=50)
    p_frz.add_argument("--id", dest="freeze_id", default="")
    p_frz.add_argument("--duration", type=float, default=10.0, help="Seconds to run freeze loop (for 'run')")

    p_snap = sub.add_parser("snapshot")
    p_snap.add_argument("action", choices=["save", "diff"])
    p_snap.add_argument("--name", default="default")
    p_snap.add_argument("--address", default="")
    p_snap.add_argument("--length", type=int, default=256)
    p_snap.add_argument("-t", "--type", dest="value_type", default="int32")

    p_tbl = sub.add_parser("table")
    p_tbl.add_argument("action", choices=["list", "load", "apply"])
    p_tbl.add_argument("name", nargs="?", default="")
    p_tbl.add_argument("--unprotect", action="store_true")
    p_tbl.add_argument("--freeze", action="store_true")

    args = parser.parse_args(argv)
    engine = CEEngine(data_dir=args.data_dir, auto_reattach=True)
    try:
        if args.pid or args.process_name:
            engine.attach(pid=args.pid, process_name=args.process_name)

        cmd = args.cmd
        if cmd == "status":
            _print_json(engine.status())
        elif cmd == "ps":
            _print_json(engine.list_processes(args.filter, only_with_windows=args.windows, limit=args.limit))
        elif cmd == "attach":
            if args.target.isdigit():
                _print_json(engine.attach(pid=int(args.target)))
            elif args.target:
                _print_json(engine.attach(process_name=args.target))
            else:
                _print_json(engine.status())
        elif cmd == "detach":
            _print_json(engine.detach(clear_freeze=args.clear_freeze))
        elif cmd == "modules":
            _print_json(engine.list_modules(args.filter, limit=args.limit))
        elif cmd == "regions":
            _print_json(
                engine.list_regions(
                    writable_only=args.writable,
                    executable_only=args.executable,
                    module_filter=args.module,
                    limit=args.limit,
                )
            )
        elif cmd == "scan":
            writable = False if args.all_pages else None
            _print_json(
                engine.first_scan(
                    value=_coerce_value(args.value),
                    value_max=_coerce_value(args.value_max),
                    value_type=args.value_type,
                    mode=args.mode,
                    epsilon=args.epsilon,
                    alignment=args.align,
                    writable_only=writable,
                    module_filter=args.module,
                    start_addr=args.start,
                    end_addr=args.end,
                    case_sensitive=args.case_sensitive,
                    session_id=args.session,
                    preview_limit=args.preview,
                )
            )
        elif cmd == "next":
            known_modes = {
                "exact", "range", "changed", "unchanged", "increased", "decreased",
                "increased_by", "decreased_by", "approx", "not_equal", "greater_than", "less_than",
            }
            if args.mode_or_value.lower() in known_modes:
                mode = args.mode_or_value.lower()
                val = args.value
            else:
                mode = "exact"
                val = args.mode_or_value
            _print_json(
                engine.next_scan(
                    mode=mode,
                    value=_coerce_value(val),
                    value_max=_coerce_value(args.value_max),
                    epsilon=args.epsilon,
                    session_id=args.session,
                    preview_limit=args.preview,
                )
            )
        elif cmd == "undo-scan":
            _print_json(engine.undo_scan(session_id=args.session))
        elif cmd == "results":
            _print_json(
                engine.get_results(
                    session_id=args.session,
                    offset=args.offset,
                    limit=args.limit,
                    module_only=args.module_only,
                    changed_only=args.changed_only,
                    sort_by=args.sort,
                )
            )
        elif cmd == "read":
            _print_json(engine.read(args.addresses, value_type=args.value_type, length=args.length))
        elif cmd == "write":
            _print_json(
                engine.write(
                    address=args.address,
                    value=args.value,
                    value_type=args.value_type,
                    unprotect=args.unprotect,
                    verify_delay_ms=args.delay,
                    null_terminate=args.null_terminate,
                    label=args.label,
                )
            )
        elif cmd == "undo":
            _print_json(engine.undo_write(count=args.count))
        elif cmd == "hexdump":
            res = engine.hexdump(args.address, length=args.length, width=args.width)
            _print_json(res)
        elif cmd == "inspect":
            _print_json(
                engine.inspect_candidates(
                    session_id=args.session,
                    addresses=args.addresses or None,
                    limit=args.limit,
                    window_bytes=args.window,
                )
            )
        elif cmd == "watch":
            _print_json(
                engine.watch(
                    addresses=args.addresses,
                    value_type=args.value_type,
                    duration_ms=args.duration,
                    interval_ms=args.interval,
                )
            )
        elif cmd == "ptr-resolve":
            _print_json(engine.pointer_resolve(args.expressions, value_type=args.value_type))
        elif cmd == "ptr-scan":
            _print_json(
                engine.pointer_scan(
                    target=args.target,
                    max_depth=args.depth,
                    max_offset=args.max_offset,
                    static_modules=args.module or None,
                    extra_roots=args.root or None,
                    max_results=args.limit,
                    timeout_s=args.timeout,
                )
            )
        elif cmd == "freeze":
            if args.action == "run":
                engine.freezer.ensure_running()
                end = time.perf_counter() + max(0.1, args.duration)
                while time.perf_counter() < end:
                    time.sleep(0.1)
                _print_json(engine.freezer.list_all())
            else:
                _print_json(
                    engine.freeze(
                        action=args.action,
                        address=args.address,
                        value=args.value,
                        value_type=args.value_type,
                        interval_ms=args.interval,
                        freeze_id=args.freeze_id,
                        start_thread=False,
                    )
                )
        elif cmd == "snapshot":
            _print_json(
                engine.snapshot(
                    action=args.action,
                    name=args.name,
                    address=args.address,
                    length=args.length,
                    value_type=args.value_type,
                )
            )
        elif cmd == "table":
            _print_json(
                engine.table(
                    action=args.action,
                    name=args.name,
                    unprotect=args.unprotect,
                    apply_freeze=args.freeze,
                )
            )
        return 0
    except MemoryErrorEx as exc:
        _print_json(exc.to_dict())
        return 1
    except Exception as exc:
        _print_json({"ok": False, "error": f"{type(exc).__name__}: {exc}"})
        return 1
    finally:
        engine.close()


if __name__ == "__main__":
    raise SystemExit(main())
