#!/usr/bin/env bash
set -euo pipefail

AGENT="all"
DRY_RUN=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --agent) AGENT="$2"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    *) echo "Unknown arg: $1" >&2; exit 1 ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(dirname "$SCRIPT_DIR")"
SKILL_SRC="$REPO_ROOT/skills/machdive"

install_target() {
  local name="$1"
  local dst="$2"
  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "[DryRun] Would install skill for '$name' -> $dst"
  else
    mkdir -p "$(dirname "$dst")"
    rm -rf "$dst"
    cp -R "$SKILL_SRC" "$dst"
    echo "Installed MachDive skill for '$name' -> $dst"
  fi
}

case "$AGENT" in
  all)
    install_target "claude" "$HOME/.claude/skills/machdive"
    install_target "codex" "$HOME/.codex/skills/machdive"
    install_target "antigravity" "$HOME/.gemini/config/skills/machdive"
    install_target "cursor" "$HOME/.cursor/skills/machdive"
    install_target "gemini" "$HOME/.gemini/skills/machdive"
    install_target "opencode" "$HOME/.config/opencode/skills/machdive"
    ;;
  claude) install_target "claude" "$HOME/.claude/skills/machdive" ;;
  codex) install_target "codex" "$HOME/.codex/skills/machdive" ;;
  antigravity) install_target "antigravity" "$HOME/.gemini/config/skills/machdive" ;;
  cursor) install_target "cursor" "$HOME/.cursor/skills/machdive" ;;
  gemini) install_target "gemini" "$HOME/.gemini/skills/machdive" ;;
  opencode) install_target "opencode" "$HOME/.config/opencode/skills/machdive" ;;
  *) echo "Unknown agent: $AGENT" >&2; exit 1 ;;
esac

echo "MachDive installation complete."
