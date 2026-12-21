"""Comprehensive unit, live Win32, and MCP stdio integration tests for ce-agent."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from ce_agent.engine import CEEngine
from ce_agent.types import compile_aob_pattern, decode_value, encode_value, parse_pointer_expression


class UnitTypeTests(unittest.TestCase):
    def test_numeric_roundtrip(self) -> None:
        for vtype, val in [
            ("int8", -42),
            ("uint8", 250),
            ("int16", -12345),
            ("uint16", 60000),
            ("int32", -987654321),
            ("uint32", 3123456789),
            ("int64", -123456789012345),
            ("uint64", 1234567890123456789),
            ("float", 12.5),
            ("double", 98765.4321),
        ]:
            raw = encode_value(val, vtype)
            got = decode_value(raw, vtype)
            if vtype in ("float", "double"):
                self.assertAlmostEqual(got, val, places=4)
            else:
                self.assertEqual(got, val)

    def test_aob_wildcards_and_nibbles(self) -> None:
        rx, n, exact = compile_aob_pattern("A1 ?? C? ?4 55")
        self.assertEqual(n, 5)
        self.assertIsNone(exact)
        self.assertIsNotNone(rx.search(b"\x00\xA1\xFF\xC9\x24\x55\x00"))
        self.assertIsNone(rx.search(b"\x00\xA1\xFF\xD9\x24\x55\x00"))

        rx2, n2, exact2 = compile_aob_pattern("DEAD BEEF")
        self.assertEqual(n2, 4)
        self.assertEqual(exact2, b"\xDE\xAD\xBE\xEF")
        self.assertIsNotNone(rx2.search(b"\xDE\xAD\xBE\xEF"))

    def test_pointer_expr_parsing(self) -> None:
        base, offs = parse_pointer_expression("game.exe+0x12A40->0x10->+0x48")
        self.assertEqual(base, "game.exe+0x12A40")
        self.assertEqual(offs, [0x10, 0x48])

        base2, offs2 = parse_pointer_expression("[[game.exe+0x12A40]+0x10]+0x48")
        self.assertEqual(base2, "game.exe+0x12A40")
        self.assertEqual(offs2, [0x10, 0x48])


class LiveTargetIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.target = subprocess.Popen(
            [sys.executable, "-u", str(ROOT / "tests" / "target_app.py")],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
        )
        assert self.target.stdout is not None
        ready_line = self.target.stdout.readline()
        self.info = json.loads(ready_line)
        self.assertTrue(self.info["ready"])
        self.engine = CEEngine(data_dir=self.tmp.name)

    def tearDown(self) -> None:
        self.engine.close()
        try:
            assert self.target.stdin is not None
            self.target.stdin.write("quit\n")
            self.target.stdin.flush()
            self.target.wait(timeout=3)
        except Exception:
            self.target.kill()
        finally:
            for stream in (self.target.stdin, self.target.stdout, self.target.stderr):
                if stream is not None:
                    stream.close()
        self.tmp.cleanup()

    def _cmd(self, line: str) -> dict[str, object]:
        assert self.target.stdin is not None and self.target.stdout is not None
        self.target.stdin.write(line + "\n")
        self.target.stdin.flush()
        return json.loads(self.target.stdout.readline())

    def test_full_ce_workflow(self) -> None:
        pid = int(self.info["pid"])
        hp_addr = str(self.info["hp_addr"])
        stats_addr = str(self.info["stats_addr"])
        stamina_addr = str(self.info["stamina_addr"])
        sig_addr = str(self.info["sig_addr"])
        utf16_addr = str(self.info["name_utf16_addr"])
        root_ptr_addr = str(self.info["root_ptr_addr"])
        guard_addr = str(self.info["guard_hp_addr"])
        counter_addr = str(self.info["counter_addr"])

        # 1. Process list, attach, modules, regions
        ps = self.engine.list_processes(name_filter="python")
        self.assertTrue(any(p["pid"] == pid for p in ps["processes"]))
        att = self.engine.attach(pid=pid)
        self.assertEqual(att["access_mode"], "read_write")
        self.assertEqual(att["arch"], "x64")
        mods = self.engine.list_modules(limit=20)
        self.assertGreater(mods["total_count"], 0)
        regs = self.engine.list_regions(writable_only=True, limit=20)
        self.assertGreater(regs["total_regions"], 0)

        # 2. First scan + next scan (decreased_by) + undo_scan
        s1 = self.engine.first_scan(value=133742, value_type="int32", mode="exact", session_id="hp")
        self.assertGreaterEqual(s1["count"], 1)
        self._cmd("dmg 25")
        s2 = self.engine.next_scan(mode="decreased_by", value=25, session_id="hp")
        self.assertGreaterEqual(s2["count"], 1)
        addrs_after = {r["address"] for r in self.engine.get_results(session_id="hp", limit=50)["results"]}
        self.assertIn(hp_addr, addrs_after)

        us = self.engine.undo_scan(session_id="hp")
        self.assertEqual(us["restored_scan_num"], 1)
        s2_again = self.engine.next_scan(mode="exact", value=133717, session_id="hp")
        self.assertGreaterEqual(s2_again["count"], 1)

        # 3. Float approx scan
        f1 = self.engine.first_scan(value=88.25, value_type="float", mode="approx", epsilon=0.05, session_id="stam")
        self.assertGreaterEqual(f1["count"], 1)
        self._cmd("stamina 41.5")
        f2 = self.engine.next_scan(mode="decreased", session_id="stam")
        f2_addrs = {r["address"] for r in self.engine.get_results(session_id="stam", limit=50)["results"]}
        self.assertIn(stamina_addr, f2_addrs)

        # 4. AoB wildcard scan & UTF-16 string scan
        aob = self.engine.first_scan(
            value="A1 B2 ?? D4 55 ?? 77 88 99 AA BB CC DE AD BE EF",
            value_type="aob",
            session_id="aob",
            start_addr=stats_addr,
            end_addr=f"0x{int(stats_addr, 16) + 0x100:X}",
        )
        self.assertEqual(aob["count"], 1)
        self.assertEqual(aob["results"][0]["address"], sig_addr)

        u16 = self.engine.first_scan(
            value="EVA02_Pilot",
            value_type="string_utf16",
            session_id="u16",
            start_addr=stats_addr,
            end_addr=f"0x{int(stats_addr, 16) + 0x100:X}",
        )
        self.assertEqual(u16["count"], 1)
        self.assertEqual(u16["results"][0]["address"], utf16_addr)

        # 5. Unknown initial snapshot -> changed scan
        snap_init = self.engine.first_scan(
            value_type="int32",
            mode="unknown_initial",
            session_id="unk",
            start_addr=stats_addr,
            end_addr=f"0x{int(stats_addr, 16) + 0x100:X}",
        )
        self.assertEqual(snap_init["stage"], "snapshot")
        self._cmd("gold 500")
        unk_next = self.engine.next_scan(mode="increased_by", value=500, session_id="unk")
        self.assertGreaterEqual(unk_next["count"], 1)
        self.assertEqual(unk_next["results"][0]["address"], self.info["gold_addr"])

        # 6. All-numeric scan
        alln = self.engine.first_scan(
            value=988154,
            value_type="all_numeric",
            mode="exact",
            session_id="alln",
            start_addr=stats_addr,
            end_addr=f"0x{int(stats_addr, 16) + 0x100:X}",
        )
        self.assertGreaterEqual(alln["count"], 1)

        # 7. Write + verify + undo
        wr = self.engine.write(hp_addr, 999999, value_type="int32", label="god_hp")
        self.assertTrue(wr["verified"])
        self.assertEqual(self._cmd("state")["values"]["hp"], 999999)
        un = self.engine.undo_write(count=1)
        self.assertEqual(un["restored_count"], 1)
        self.assertTrue(un["restored"][0]["verified"])
        self.assertEqual(self._cmd("state")["values"]["hp"], 133717)

        # 8. Batch write
        bw = self.engine.batch_write(
            [
                {"address": hp_addr, "value": 555555, "type": "int32"},
                {"address": self.info["gold_addr"], "value": 777777, "type": "int32"},
            ]
        )
        self.assertTrue(bw["ok"])
        st = self._cmd("state")["values"]
        self.assertEqual(st["hp"], 555555)
        self.assertEqual(st["gold"], 777777)

        # 9. Hexdump, inspect_candidates, watch, snapshot diff
        hd = self.engine.hexdump(stats_addr, length=64)
        self.assertEqual(hd["bytes_read"], 64)
        self.assertIn("i32=555555", hd["dump_text"])

        insp = self.engine.inspect_candidates(addresses=[hp_addr], window_bytes=32)
        self.assertEqual(insp["count"], 1)
        self.assertGreater(insp["candidates"][0]["score"], 0)

        self._cmd("counter on")
        wt = self.engine.watch(addresses=[counter_addr, hp_addr], value_type="int32", duration_ms=350, interval_ms=40)
        self.assertEqual(wt["watched"][0]["address"], counter_addr)
        self.assertGreater(wt["watched"][0]["change_count"], 0)
        self._cmd("counter off")

        self.engine.snapshot(action="save", name="stats_s1", address=stats_addr, length=64)
        self._cmd("dmg 111")
        df = self.engine.snapshot(action="diff", name="stats_s1", value_type="int32")
        self.assertTrue(any(d["offset"] == "+0x0" and d["delta"] == -111 for d in df["diffs"]))

        # 10. Pointer resolve & reverse pointer scan (2-hop chain root_ptr -> mid+0x10 -> stats+0x0)
        chain_expr = f"{root_ptr_addr}->0x10->0x0"
        pr = self.engine.pointer_resolve([chain_expr], value_type="int32")
        self.assertTrue(pr["results"][0]["ok"])
        self.assertEqual(pr["results"][0]["address"], hp_addr)
        self.assertEqual(pr["results"][0]["value"], 555444)

        pscan = self.engine.pointer_scan(
            target=hp_addr,
            max_depth=2,
            max_offset=0x40,
            extra_roots=[root_ptr_addr],
            max_total_mb=128,
            timeout_s=10.0,
        )
        self.assertTrue(
            any(c["expr"] == chain_expr and c["verified"] for c in pscan["chains"]),
            f"Expected {chain_expr} in {pscan['chains'][:10]}",
        )

        # 10b. Overwrite detection when game tick loop fights a single write
        self._cmd("guard on")
        time.sleep(0.05)
        ow = self.engine.write(guard_addr, 4242, value_type="int32", verify_delay_ms=100)
        self.assertFalse(ow["verified"])
        self.assertTrue(ow.get("overwritten_immediately"))
        self._cmd("guard off")

        # 11. Freeze against fighting background thread
        self._cmd("guard on")
        time.sleep(0.06)
        frz = self.engine.freeze(action="add", address=guard_addr, value=9999, value_type="int32", interval_ms=10, label="lock_guard")
        fid = frz["entry"]["id"]
        time.sleep(0.25)
        self._cmd("guard off")
        time.sleep(0.06)
        status_frz = self.engine.freeze(action="list")["entries"][0]
        self.assertGreater(status_frz["rewrite_count"], 1)
        self.assertEqual(self._cmd("state")["values"]["guard_hp"], 9999)
        self.engine.freeze(action="remove", freeze_id=fid)

        # 12. Cheat table JSON + CE .CT XML roundtrip
        entries = [
            {"name": "HP", "address": chain_expr, "type": "int32", "value": 888888, "frozen": False},
            {"name": "Gold", "address": self.info["gold_addr"], "type": "int32", "value": 123456, "frozen": False},
        ]
        sv_json = self.engine.table(action="save", name="demo_table.json", entries=entries, notes="test table")
        self.assertTrue(sv_json["ok"])
        ld_json = self.engine.table(action="load", name="demo_table.json")
        self.assertEqual(ld_json["count"], 2)
        self.assertEqual(ld_json["entries"][0]["live_value"], 555444)

        ap = self.engine.table(action="apply", name="demo_table.json")
        self.assertTrue(ap["ok"])
        self.assertEqual(self._cmd("state")["values"]["hp"], 888888)
        self.assertEqual(self._cmd("state")["values"]["gold"], 123456)

        ct_path = str(Path(self.tmp.name) / "demo.CT")
        sv_ct = self.engine.table(action="save", name=ct_path, entries=entries)
        self.assertEqual(sv_ct["format"], "ce_xml")
        ld_ct = self.engine.table(action="load", name=ct_path)
        self.assertEqual(ld_ct["count"], 2)
        self.assertEqual(ld_ct["entries"][0]["address"], chain_expr)

    def test_mcp_stdio_protocol(self) -> None:
        mcp_proc = subprocess.Popen(
            [sys.executable, "-u", "-m", "ce_agent.server", "--data-dir", str(Path(self.tmp.name) / "mcp")],
            cwd=str(ROOT),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
        )
        assert mcp_proc.stdin is not None and mcp_proc.stdout is not None

        def rpc(msg: dict[str, object], expect_reply: bool = True):
            mcp_proc.stdin.write(json.dumps(msg) + "\n")
            mcp_proc.stdin.flush()
            if not expect_reply:
                return None
            raw = mcp_proc.stdout.readline()
            return json.loads(raw)

        try:
            init = rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "test", "version": "1.0"}}})
            self.assertEqual(init["result"]["serverInfo"]["name"], "ce-agent")
            self.assertIn("resources", init["result"]["capabilities"])
            rpc({"jsonrpc": "2.0", "method": "notifications/initialized"}, expect_reply=False)

            tools = rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
            tool_map = {t["name"]: t for t in tools["result"]["tools"]}
            names = set(tool_map.keys())
            self.assertIn("ce_first_scan", names)
            self.assertIn("ce_write", names)
            self.assertIn("ce_pointer_scan", names)
            self.assertIn("ce_open_panel", names)
            self.assertEqual(tool_map["ce_open_panel"]["_meta"]["ui"]["resourceUri"], "ui://ce-agent/panel.html")
            self.assertEqual(tool_map["ce_app_dashboard"]["_meta"]["ui"]["visibility"], ["app"])

            res_list = rpc({"jsonrpc": "2.0", "id": 21, "method": "resources/list", "params": {}})
            self.assertEqual(res_list["result"]["resources"][0]["uri"], "ui://ce-agent/panel.html")
            self.assertEqual(res_list["result"]["resources"][0]["mimeType"], "text/html;profile=mcp-app")

            res_read = rpc({"jsonrpc": "2.0", "id": 22, "method": "resources/read", "params": {"uri": "ui://ce-agent/panel.html"}})
            html_doc = res_read["result"]["contents"][0]["text"]
            self.assertIn("<title>CE-Agent</title>", html_doc)
            self.assertLess(len(html_doc.encode("utf-8")), 10 * 1024 * 1024)

            panel_open = rpc({"jsonrpc": "2.0", "id": 23, "method": "tools/call", "params": {"name": "ce_open_panel", "arguments": {}}})
            self.assertFalse(panel_open["result"]["isError"])
            self.assertTrue(panel_open["result"]["structuredContent"]["ok"])

            att = rpc({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "ce_attach", "arguments": {"pid": int(self.info["pid"])}}})
            self.assertFalse(att["result"]["isError"])

            rd = rpc({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "ce_read", "arguments": {"addresses": [self.info["hp_addr"]], "value_type": "int32"}}})
            self.assertEqual(rd["result"]["structuredContent"]["results"][0]["value"], 133742)

            wr = rpc({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "ce_write", "arguments": {"address": self.info["hp_addr"], "value": 424242, "value_type": "int32"}}})
            self.assertTrue(wr["result"]["structuredContent"]["verified"])
            self.assertEqual(self._cmd("state")["values"]["hp"], 424242)

            un = rpc({"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "ce_undo_write", "arguments": {"count": 1}}})
            self.assertEqual(un["result"]["structuredContent"]["restored_count"], 1)
            self.assertEqual(self._cmd("state")["values"]["hp"], 133742)
        finally:
            if mcp_proc.stdin is not None:
                mcp_proc.stdin.close()
            mcp_proc.wait(timeout=3)
            for stream in (mcp_proc.stdout, mcp_proc.stderr):
                if stream is not None:
                    stream.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
