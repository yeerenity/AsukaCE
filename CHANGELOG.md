# Changelog

All notable changes to **AsukaCE** (`ce-agent`) will be documented in this file.

## [0.1.0] - 2026-12-21

### Added
- Zero-dependency Windows Win32 memory engine (`ce_agent/win32.py`, `ce_agent/process.py`) with 64-bit-safe `ctypes` bindings, `x86`/`x64` auto-detection, module+offset symbolization, and automatic `read_only` fallback.
- Disk-backed multi-stage memory scanner (`ce_agent/scanner.py`) supporting `int8/16/32/64`, `uint8/16/32/64`, `float`, `double`, `string_ascii/utf8/utf16`, wildcard/nibble `aob`, `bytes`, `all_numeric`, `unknown_initial` snapshots, `undo_scan`, and coalesced page reads.
- Inspection and pointer suite (`ce_agent/inspector.py`): `hexdump`, `inspect_candidates`, `watch`, `snapshot` save/diff, `pointer_resolve`, and page-bucketed reverse BFS `pointer_scan`.
- Safe modifier (`ce_agent/modifier.py`): backup-backed `write`/`batch_write` with optional `VirtualProtectEx` restoration, readback verification and overwrite detection, `undo_write`, background `freeze` thread, and `.json` / basic Cheat Engine `.CT` XML cheat tables.
- Zero-dependency JSON-RPC 2.0 MCP stdio server (`ce_agent/server.py`, 25 `ce_*` tools) and standalone CLI (`ce_agent/cli.py`).
- Pre-bundled offline EVA-02 / Asuka-themed MCP App sidebar UI (`ce_agent/panel.html`, built with `@modelcontextprotocol/ext-apps`) supporting both `aux_pane` and `global` entrypoints, light/dark host themes, live polling, inline edits, and chat handoff.
- `ce-agent-workflow` skill, EVA-02 vector logo (`assets/logo.svg`), local release validator (`scripts/validate_plugin.py`), MIT license, and automated unit/integration/MCP protocol tests.
