<div align="center">
  <img src="assets/logo.svg" alt="AsukaCE Logo" width="124" height="124" />
  <h1>AsukaCE</h1>
  <p><strong>Zero-dependency Windows Cheat Engine-style MCP Server, EVA-02 Tactical Sidebar UI & CLI for Antigravity</strong></p>
  <p>让 AI 助手直接扫描、定位、校验、修改本地 Windows 进程内存，并自带 EVA-02 明日香配色交互侧边栏。</p>
  <p>
    <img src="https://img.shields.io/badge/Platform-Windows%2010%2F11%20x64-ff2e3b?style=flat-square" alt="Platform Windows" />
    <img src="https://img.shields.io/badge/Python-3.10%2B-ff9c2a?style=flat-square" alt="Python 3.10+" />
    <img src="https://img.shields.io/badge/MCP-25%20Tools%20%2B%20App%20UI-20e38c?style=flat-square" alt="MCP Tools" />
    <img src="https://img.shields.io/badge/License-MIT-3b82f6?style=flat-square" alt="MIT License" />
    <img src="https://img.shields.io/badge/Version-0.1.0-dc2626?style=flat-square" alt="Version 0.1.0" />
  </p>
</div>

---

> **Intended Use & Safety / 合规与使用边界**
>
> **AsukaCE** (`ce-agent`) is built strictly for **local debugging, reverse engineering your own binaries, and single-player offline games**. It uses standard documented Win32 APIs only (`OpenProcess`, `VirtualQueryEx`, `ReadProcessMemory`, `WriteProcessMemory`) — **no kernel drivers, no anti-cheat bypass, no DLL injection, and no online multiplayer manipulation**.
>
> 本工具仅用于**本机调试、自有程序分析与单机离线游戏**；不包含任何内核驱动、反作弊绕过、注入隐藏或联机作弊能力。

---

## Highlights / 核心亮点

- **Zero Runtime Dependencies（零运行时依赖）**：纯 Python 标准库 + `ctypes` Win32 绑定；侧边栏面板已预编译为离线单文件 HTML（`ce_agent/panel.html`），终端用户**无需安装 pip 包或 Node.js**。
- **Agent-Native Results（AI 可直读、可串联、直接出结果）**：全部 **25 个 `ce_*` MCP 工具**同时返回结构化 `structuredContent` 与紧凑 JSON 文本，支持磁盘持久化扫描会话、前/后值与 `Δ` 变化量、错误原因与 `hint` 提示。
- **EVA-02 Tactical Sidebar UI（二号机明日香配色侧边栏）**：
  - 绯红（`#ff2e3b`）+ 战斗服琥珀橙（`#ff9c2a`）+ 四眼感应翠绿（`#20e38c`），自动适配 Antigravity 深色/浅色主题。
  - 顶边斜纹警戒条、呼吸状态灯、等宽 `tabular-nums` 十六进制排版、`00` 字节自动降噪。
  - 覆盖 **扫描 / 进程 / 内存与指针 / 冻结 / 作弊表** 5 个分页，支持 2s `Live` 无感刷新与**一键发回对话上下文**。
- **Safe Modification（可验证、可回滚）**：每次写入自动保存原始字节至撤销日志，支持可选 `VirtualProtectEx` 临时解保护并还原、写入后回读校验并检测 `overwritten_immediately`，支持 `ce_undo_write` 一键恢复。

---

## Capabilities / 功能矩阵

| 模块 | 工具 / 能力 |
| :--- | :--- |
| **进程与模块** | `ce_list_processes`（含 x86/x64、内存 MB、窗口标题）、`ce_attach`（写权限受限时自动降级 `read_only`）、`ce_detach`、`ce_list_modules`、`ce_list_regions` |
| **多阶段磁盘扫描** | `ce_first_scan`、`ce_next_scan`、`ce_undo_scan`、`ce_get_results`、`ce_scan_sessions`；类型支持 `int8/16/32/64`、`uint8/16/32/64`、`float`、`double`、`string_ascii/utf8/utf16`、`aob`（`??` / 半字节 `4?` / `DEAD BEEF`）、`bytes`、`all_numeric`；模式支持 `exact`、`range`、`approx`、`unknown_initial` 快照、`changed`、`unchanged`、`increased/decreased`、`increased_by/decreased_by` |
| **内存查看与分析** | `ce_hexdump`（hex + ASCII + `i32`/`f32`/指针符号）、`ce_inspect_candidates`（周围结构体拆解与打分）、`ce_watch`（实时采样统计变化次数/极值）、`ce_snapshot`（命名区域快照 diff） |
| **指针链工具** | `ce_pointer_resolve`（支持 `mod.exe+0x10->0x8->0x20` 与 `[[mod.exe+0x10]+0x8]+0x20`）、`ce_pointer_scan`（按页分桶反向 BFS，返回已回验的静态指针链） |
| **修改、冻结与作弊表** | `ce_read`、`ce_write`、`ce_batch_write`、`ce_undo_write`、`ce_freeze`（后台守护线程锁值）、`ce_table`（`.json` 与基础 Cheat Engine `.CT` XML 互导） |
| **侧边栏 MCP App** | `ce_open_panel`（支持右侧辅助栏 `aux_pane` 与左侧全局入口 `global`）、`ce_app_dashboard` |

---

## Requirements / 环境要求

- **OS**: Windows 10 / 11 (x64)
- **Python**: 3.10+ 且 `python` 可在 `PATH` 中直接调用
  - *Windows 提示*：如果 `python` 指向 Microsoft Store 占位符，请在「应用执行别名」中关闭它，或在本地 `mcp_config.json` 中把 `"command"` 改为真实的 `python.exe` 绝对路径。
- **权限说明**：普通用户可调试常规用户态进程；以管理员运行的单机进程会返回 `ERROR_ACCESS_DENIED (5)`，此时需以管理员身份运行宿主客户端/终端。

---

## Quick Start / 安装与使用

### 1. 一键从 GitHub 安装（推荐）

```powershell
agy plugin install https://github.com/yeerenity/AsukaCE
```

### 2. 手动本地安装

将本仓库复制到 `%USERPROFILE%\.gemini\config\plugins\ce-agent\`（或在仓库目录内执行 `agy plugin install .`），然后在 Antigravity 中重启/刷新 **MCP Servers**（**Plugins → Installed → AsukaCE · Memory Toolkit → MCP → ⋮ → Restart**）。

### 3. 打开 EVA-02 侧边栏面板

- 点击右侧辅助栏顶部的 **`+`** 菜单选择 **CE-Agent**，或在左侧栏直接打开 **CE-Agent**。
- 或者直接在对话里说：*“打开 CE-Agent 侧边栏并列出当前窗口进程”*。

### 4. 直接用对话驱动

- *“帮我附加到 `demo.exe`，扫描当前金币 `1200`（int32）”*
- *“金币刚减少了 `50`，继续筛选并改成 `99999`，验证是否被覆写”*
- *“对定位到的地址做 2 级指针扫描，保存成 `demo.CT`”*

---

## CLI Usage / 命令行用法

除了 MCP 工具和侧边栏，也可以直接在 PowerShell 里调用：

```powershell
python -m ce_agent status
python -m ce_agent ps --windows
python -m ce_agent attach demo.exe
python -m ce_agent scan 100 -t int32
python -m ce_agent next decreased_by 15
python -m ce_agent results --limit 20
python -m ce_agent write 0x12345678 9999 -t int32
python -m ce_agent undo
```

---

## Development / 开发与自检

```powershell
# 运行单元测试 + 实时进程集成测试 + MCP stdio 协议测试
python -m unittest discover -s tests -v

# 本地插件结构与可移植性检查
python scripts/validate_plugin.py

# 官方严格校验（如已安装 agy CLI）
agy plugin validate --strict .

# 修改 ui/src/* 后重新构建离线侧边栏产物 ce_agent/panel.html
cd ui
npm install
npm run build
```

---

## Repository Layout / 目录结构

```text
AsukaCE/
├── plugin.json                 # Antigravity 插件清单
├── mcp_config.json             # 可移植 MCP stdio 启动配置
├── assets/logo.svg             # 二号机主题 1:1 矢量 Logo
├── skills/ce-agent-workflow/   # Agent 标准化工作流 SKILL.md
├── ce_agent/                   # 零依赖 Python 引擎 + MCP 服务 + 预编译 panel.html
├── ui/                         # 侧边栏 MCP App 源码与 esbuild 打包脚本
├── tests/                      # 模拟目标进程与完整自动化测试集
├── scripts/validate_plugin.py  # 本地清单与可移植性检查脚本
├── CHANGELOG.md                # 版本更新记录
├── LICENSE                     # MIT 协议
└── README.md
```

---

## License

Released under the [MIT License](LICENSE) © 2026 [yeerenity](https://github.com/yeerenity).
