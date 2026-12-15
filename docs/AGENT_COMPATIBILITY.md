# Cross-Agent Compatibility

MachDive works out of the box with every major AI coding and desktop agent through two standardized interfaces:

1. **Universal `SKILL.md` (`agentskills.io`):**
   - `skills/machdive/` (canonical)
   - `.agents/skills/machdive/` (Codex CLI, Antigravity, Gemini CLI, Cursor, OpenCode)
   - `.claude/skills/machdive/` (Claude Code)
   - `.claude-plugin/plugin.json` (Claude Code plugin descriptor)

2. **Model Context Protocol (`MCP 2024-11-05`):**
   - Native `stdio` server: `machdive mcp` (or Python fallback `python -m machdive.mcp_server`)
   - Streamable HTTP endpoint: `POST http://127.0.0.1:17420/mcp`
   - Pre-built configs in [`configs/mcp/`](../configs/mcp/) for Claude Code, Codex CLI, Antigravity, Cursor, Windsurf, Cline, and Gemini CLI.
