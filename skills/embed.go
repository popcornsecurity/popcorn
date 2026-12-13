package skills

import _ "embed"

// PopcornSkillMarkdown embeds the /popcorn Guided Rollout SKILL.md for Claude Code, Codex, and MCP prompts.
//
//go:embed popcorn/SKILL.md
var PopcornSkillMarkdown string
