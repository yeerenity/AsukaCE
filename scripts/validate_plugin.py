"""Local structural and portability validator for the ce-agent Antigravity plugin."""

from __future__ import annotations

import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parent.parent

ALLOWED_PLUGIN_FIELDS = {
    "name",
    "displayName",
    "version",
    "description",
    "logo",
    "suggestedPrompts",
    "author",
    "homepage",
    "repository",
    "disabled",
}
ALLOWED_LOGO_EXTS = {".png", ".svg", ".jpg", ".jpeg", ".webp"}


def fail(msg: str) -> None:
    print(f"[FAIL] {msg}")
    raise SystemExit(1)


def main() -> int:
    # 1. plugin.json checks
    pj_path = ROOT / "plugin.json"
    if not pj_path.exists():
        fail("Missing plugin.json")
    pj = json.loads(pj_path.read_text(encoding="utf-8"))
    unknown = set(pj.keys()) - ALLOWED_PLUGIN_FIELDS
    if unknown:
        fail(f"Unknown top-level fields in plugin.json: {sorted(unknown)}")
    for req in ("name", "description"):
        if not str(pj.get(req, "")).strip():
            fail(f"plugin.json missing required field '{req}'")
    if not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", str(pj["name"])):
        fail(f"plugin.json name should be lowercase kebab-case: {pj['name']!r}")

    logo_rel = pj.get("logo")
    if logo_rel:
        if "://" in logo_rel or Path(logo_rel).is_absolute():
            fail(f"logo must be a relative path, got: {logo_rel}")
        lp = ROOT / logo_rel
        if not lp.exists() or lp.suffix.lower() not in ALLOWED_LOGO_EXTS:
            fail(f"logo file missing or invalid extension: {lp}")

    prompts = pj.get("suggestedPrompts", [])
    if len(prompts) > 3:
        fail(f"suggestedPrompts has {len(prompts)} entries (recommended/used max is 3)")

    # 2. mcp_config.json portability checks
    mc_path = ROOT / "mcp_config.json"
    if not mc_path.exists():
        fail("Missing mcp_config.json")
    mc_raw = mc_path.read_text(encoding="utf-8")
    mc = json.loads(mc_raw)
    servers = mc.get("mcpServers") or {}
    if not servers:
        fail("mcp_config.json declares no mcpServers")
    for sname, cfg in servers.items():
        cmd = str(cfg.get("command", ""))
        if ":" in cmd or cmd.startswith(("\\\\", "/")):
            fail(f"Server '{sname}' uses non-portable absolute command path: {cmd}")
    if re.search(r"C:\\Users\\", mc_raw, re.IGNORECASE):
        fail("mcp_config.json contains a hardcoded user directory path")

    # 3. SKILL.md frontmatter check
    skill_path = ROOT / "skills" / "ce-agent-workflow" / "SKILL.md"
    if not skill_path.exists():
        fail("Missing skills/ce-agent-workflow/SKILL.md")
    skill_txt = skill_path.read_text(encoding="utf-8")
    if not skill_txt.startswith("---\n") or "\nname:" not in skill_txt[:300] or "\ndescription:" not in skill_txt[:600]:
        fail("SKILL.md missing valid YAML frontmatter (name/description)")

    # 4. Pre-built offline sidebar HTML check
    panel_path = ROOT / "ce_agent" / "panel.html"
    if not panel_path.exists():
        fail("Missing pre-built ce_agent/panel.html")
    panel_size = panel_path.stat().st_size
    if panel_size <= 0 or panel_size >= 10 * 1024 * 1024:
        fail(f"ce_agent/panel.html size out of valid bounds: {panel_size} bytes")

    # 5. Required repo docs
    for doc in ("README.md", "LICENSE", ".gitignore"):
        if not (ROOT / doc).exists():
            fail(f"Missing {doc}")

    # 6. Scan package python files for accidental absolute user paths
    for pyf in (ROOT / "ce_agent").glob("*.py"):
        txt = pyf.read_text(encoding="utf-8")
        if re.search(r"C:\\Users\\", txt, re.IGNORECASE):
            fail(f"Hardcoded user path found in {pyf}")

    print(f"[OK] Plugin '{pj['name']}' v{pj.get('version', '?')} passed all local release checks.")
    print(f"     logo={logo_rel} ({(ROOT / logo_rel).stat().st_size}B), panel.html={panel_size}B, servers={list(servers.keys())}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
