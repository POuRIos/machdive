# Universal Cross-Agent Integrations

MachDive follows the open `SKILL.md` (`agentskills.io`) and Model Context Protocol (`MCP 2024-11-05`) standards. Ready-to-use configs live in `configs/mcp/`.

| Agent | Skill Location | MCP Transport | Config File |
| :--- | :--- | :--- | :--- |
| **Claude Code** | `.claude/skills/machdive/` or `~/.claude/skills/machdive/` | `stdio` (`machdive mcp`) | `configs/mcp/claude-code.json` |
| **OpenAI Codex CLI** | `.agents/skills/machdive/` or `~/.codex/skills/machdive/` | `stdio` (`machdive mcp`) | `configs/mcp/codex.toml` |
| **Google Antigravity** | `.agents/skills/machdive/` or `~/.gemini/config/skills/machdive/` | `stdio` (`machdive mcp`) | `configs/mcp/antigravity.json` |
| **Cursor** | `.agents/skills/machdive/` or `.cursor/skills/machdive/` | `stdio` (`machdive mcp`) | `configs/mcp/cursor.json` |
| **Windsurf** | `.agents/skills/machdive/` | `stdio` (`machdive mcp`) | `configs/mcp/windsurf.json` |
| **Cline / Roo Code** | `.agents/skills/machdive/` | `stdio` (`machdive mcp`) | `configs/mcp/cline.json` |
| **Gemini CLI** | `.agents/skills/machdive/` or `~/.gemini/skills/machdive/` | `stdio` (`machdive mcp`) | `configs/mcp/gemini-cli.json` |
| **OpenCode** | `.agents/skills/machdive/` | `stdio` or `machdive_runner.py` | `configs/mcp/claude-code.json` |

## Live Multimodal Bridges
- **Gemini Live API:** `python bridges/gemini_live_bridge.py "Your goal"` (streams live foveal JPEG frames over `BidiGenerateContent` WebSocket).
- **OpenAI Realtime API:** `python bridges/openai_realtime_bridge.py "Your goal"` (streams live foveal frames over Realtime WebSocket).
