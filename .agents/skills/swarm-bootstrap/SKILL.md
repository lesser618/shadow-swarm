---
name: swarm-bootstrap
description: >-
  Scaffold, validate, and register new specialist Antigravity agents or reusable
  skills inside the Shadow Swarm without breaking frontmatter, tool names, or
  quota caps. Use when spawning a new agent, creating a skill, or expanding swarm
  capabilities.
---

# Swarm Bootstrap

Standard operating procedure for expanding the Shadow Swarm cleanly and safely.

## When to Use

- The user or `shadow-orchestrator` identifies a recurring domain that needs a dedicated specialist agent or on-demand skill.
- A verified script built by `tool-smith` is ready to be promoted into a reusable skill.

## Steps

1. Check `.agents/agents/` and `.agents/skills/` first to confirm no existing agent or skill already covers the domain.
2. Prefer creating an **on-demand Skill** (zero idle token cost) unless the task requires isolated permissions, a separate model tier (`pro` vs. `flash`), or independent subagent execution.
3. Scaffold the asset deterministically using `swarm_ctl.py`:

   - New agent: `python3 scripts/swarm_ctl.py scaffold-agent --name <kebab-name> --model flash --policy off --description "<trigger>"`
   - New skill: `python3 scripts/swarm_ctl.py scaffold-skill --name <kebab-name> --description "<trigger>"`

4. Fill in the concise operational steps and guardrails, keeping tool names strictly within the verified Antigravity built-in list.
5. Run `python3 scripts/swarm_ctl.py validate` and have `tool-auditor` issue a `PASS` before activating the new agent or skill.

## Gotchas

- Never assign `run_command` to an agent with `commandExecutionPolicy: off`.
- Never include session-specific dates, secrets, or hardcoded local paths inside reusable skills.
