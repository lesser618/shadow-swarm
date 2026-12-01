---
name: swarm-audit-gate
description: >-
  Run the fail-closed 6-gate Shadow Swarm pre-promotion audit CLI covering
  frontmatter, secrets, AST security, permissions, protocol schemas, stdlib
  hygiene, unit tests, and test-diff reward-hacking detection.
---

# Swarm Audit Gate

Standard operating procedure for running the fail-closed pre-promotion audit via `scripts/swarm_audit.py`.

## When to Use

- Before promoting any newly built CLI script, MCP adapter, specialist agent, or reusable skill.
- After editing `.agents/agents/*.md`, `.agents/skills/*/SKILL.md`, `protocols/*.json`, `scripts/*.py`, or `tests/*.py`.
- Whenever `tool-auditor` needs a deterministic `PASS` / `FAIL` verdict with reward-hacking diff inspection.

## Steps

1. Run the full 6-gate audit including `git diff HEAD` reward-hacking inspection (Tier 0, read-only):
   ```bash
   python3 scripts/swarm_audit.py --git-diff
   ```
2. Audit a standalone patch or pull-request diff in human-readable `tool-auditor` format:
   ```bash
   python3 scripts/swarm_audit.py --diff path/to/changes.diff --format markdown
   ```
3. To persist a report artifact safely, preview first with `--dry-run`, then write with an explicit `--idempotency-key`:
   ```bash
   python3 scripts/swarm_audit.py --git-diff --write-report audit-report.json --dry-run --idempotency-key release-check
   python3 scripts/swarm_audit.py --git-diff --write-report audit-report.json --idempotency-key release-check
   ```
4. If the command exits non-zero (`1`), treat the verdict as `FAIL`, route the findings table (including any `REWARD_HACKING_SUSPECTED` entries) back to `tool-smith` or `workflow-optimizer`, and re-run until exit code `0`.

## Gates Verified

- **Config & Skill Hygiene**: Frontmatter validity, verified Antigravity tool names, and absence of hardcoded user paths or session dates in skills.
- **Security & Secrets**: Static credential/private-key scan plus Python AST checks (`shell=True`, `os.system`, `eval`, `exec`, `pickle`).
- **Permission Consistency**: Read-only agents (`task-scout`, `tool-auditor`) cannot hold `write_to_file`; `commandExecutionPolicy: off` agents cannot hold `run_command`.
- **Schema Compliance**: Validates `protocols/*.json` manifests and IoT event envelopes against v1.0 schema contracts.
- **Simplicity & Tests**: Enforces Python stdlib-only imports in `scripts/` and `tests/`, and executes `swarm_ctl.py self-test` plus `unittest` discovery.
- **Reward Hacking**: Flags unified test diffs where assertions are deleted, weakened/tautological, skipped (`@unittest.skip`, `pytest.mark.skip`), or wrapped in silent `except:` blocks as `REWARD_HACKING_SUSPECTED` (`FAIL`).

## Gotchas

- Never bypass a `FAIL` exit code with `--skip-tests` when promoting production tools; reserve `--skip-tests` for rapid static or synthetic-diff iteration only.
- On-demand skills carry zero idle quota cost; do not schedule redundant high-frequency cron runs when pre-promotion invocation suffices.
