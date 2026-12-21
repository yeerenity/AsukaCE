---
name: ce-agent-workflow
description: End-to-end Cheat Engine-style local process memory scanning, narrowing, pointer scanning, safe verified modification, freezing, and cheat table workflow using the ce-agent_memory MCP tools. Use whenever the user asks to inspect, scan, locate, watch, freeze, or modify values in a local Windows process or single-player offline game.
---

# CE-Agent Memory Workflow

Use the `ce-agent_memory` MCP tools (`ce_*`) to produce a verified final result directly rather than dumping raw instructions back to the user.

## Scope & Safety
- Only attach to the user's own processes, local debugging targets, or single-player offline games.
- Never attempt to bypass anti-cheat, kernel protections, or online multiplayer server authority.
- If `ce_attach` returns `ERROR_ACCESS_DENIED` (winerror 5) or `access_mode: "read_only"`, report the exact error and `hint` rather than trying workarounds.

## Interactive Sidebar Panel
- Call `ce_open_panel()` (no required arguments) to open or refresh the **CE-Agent** interactive sidebar panel in the side pane (scan, process picker, hex dump, pointer chains, freeze list, cheat tables). Users can also open it from the side pane "+" menu or the global sidebar.

## Standard Workflow (Produce Verified Results Directly)
1. **Locate & Attach**:
   - Call `ce_list_processes(only_with_windows=True)` or filter by `name_filter`.
   - Call `ce_attach(pid=...)` and confirm `access_mode == "read_write"`, `arch`, and `main_module`.
2. **First Scan (Pick the Right Type)**:
   - Exact known integer/value: `ce_first_scan(value=..., value_type="int32")` (or `all_numeric` if unsure whether int32/int64/float/double).
   - Decimal bar/stamina/UI float: `mode="approx"` with suitable `epsilon` (e.g. `0.5` if UI rounds floats).
   - Unknown numeric bar: `mode="unknown_initial"`, ask the user to change it once in-game, then `ce_next_scan(mode="decreased"|"increased"|"changed")`.
   - Signatures/code/text: `value_type="aob"` (supports `??` and nibble wildcards like `4?`), `string_utf8`, or `string_utf16`.
3. **Narrow & Identify Real Address**:
   - Narrow iteratively with `ce_next_scan` (`exact`, `increased_by`, `decreased_by`, `changed`, `unchanged`, `range`). If a scan step eliminates everything accidentally, call `ce_undo_scan`.
   - Once candidates drop below ~30, use `ce_inspect_candidates` (surrounding struct & static module score), `ce_hexdump`, or `ce_watch` to separate the authoritative value from UI/display copies.
4. **Modify Safely & Verify**:
   - Apply `ce_write(address=..., value=..., value_type=..., verify_delay_ms=150, label=...)`.
   - Always check `verified` and `overwritten_immediately`.
   - If overwritten immediately, either check if another candidate is the real backing stat or use `ce_freeze(action="add", ...)` and verify again after a short wait.
   - Keep `undo_id` / inform the user that `ce_undo_write` can restore the original bytes.
5. **Stabilize for Reuse (Optional)**:
   - Run `ce_pointer_scan(target=..., max_depth=2, max_offset=0x400)` to look for static `module+offset` chains.
   - Save verified entries (address or pointer chain, type, description) via `ce_table(action="save", name="...", entries=[...])` (`.json` or `.CT` XML).
6. **Report Cleanly**:
   - State PID/process name, located address (and symbol/pointer chain if found), before -> after value, verification status, freeze status, and undo/table path.
