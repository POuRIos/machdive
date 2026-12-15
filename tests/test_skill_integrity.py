"""Tests skill integrity, cross-agent mirrors, MCP configs, and English-only compliance."""

from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class TestSkillIntegrity(unittest.TestCase):
    def test_skill_mirrors_are_byte_identical(self) -> None:
        base = ROOT / "skills" / "machdive"
        mirrors = [
            ROOT / ".agents" / "skills" / "machdive",
            ROOT / ".claude" / "skills" / "machdive",
        ]
        base_files = {
            p.relative_to(base): p.read_bytes()
            for p in base.rglob("*")
            if p.is_file()
        }
        self.assertIn(Path("SKILL.md"), base_files)
        for m in mirrors:
            m_files = {
                p.relative_to(m): p.read_bytes()
                for p in m.rglob("*")
                if p.is_file()
            }
            self.assertEqual(base_files, m_files, f"Mirror drift detected in {m}")

    def test_skill_frontmatter_and_length(self) -> None:
        skill_md = (ROOT / "skills" / "machdive" / "SKILL.md").read_text(encoding="utf-8")
        lines = skill_md.splitlines()
        self.assertTrue(lines[0].strip() == "---")
        self.assertLess(len(lines), 350)
        self.assertIn("name: machdive", skill_md)
        self.assertIn("description:", skill_md)

    def test_mcp_configs_and_plugin_manifest_valid_json(self) -> None:
        plugin_json = ROOT / ".claude-plugin" / "plugin.json"
        data = json.loads(plugin_json.read_text(encoding="utf-8"))
        self.assertEqual(data["name"], "machdive")
        for cfg in (ROOT / "configs" / "mcp").glob("*.json"):
            parsed = json.loads(cfg.read_text(encoding="utf-8"))
            self.assertIn("mcpServers", parsed, f"Missing mcpServers in {cfg}")

    def test_english_only_gate(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "verify_english_only.py")],
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_install_ps1_dry_run(self) -> None:
        if sys.platform != "win32":
            self.skipTest("PowerShell installer dry-run is Windows-specific")
        proc = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                str(ROOT / "scripts" / "install.ps1"),
                "-Agent",
                "all",
                "-DryRun",
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)


if __name__ == "__main__":
    unittest.main()
