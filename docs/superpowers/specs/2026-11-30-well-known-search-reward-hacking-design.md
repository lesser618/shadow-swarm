# Short Design: `/.well-known/search` Scout CLI + `REWARD_HACKING_SUSPECTED` Audit Gate

## Intent & Why
Falsifiably test whether Shadow Swarm can (1) cut documentation lookup tokens by `>60%` by retrieving top-3 `<=1,024`-token Markdown passages from `/.well-known/search` (`Accept: text/markdown`) instead of raw HTML pages, and (2) catch silent test-bypassing edits (`REWARD_HACKING_SUSPECTED` -> `FAIL`, inspired by arXiv:2611.00407) that exit-code-only test runs miss.

## Goals, Non-Goals, Anti-Goals
- **Goals**: Ship a ~30-line stdlib `scripts/well_known_search.py` CLI wired into `task-scout` and benchmark live HTML-vs-chunk token savings on `developers.cloudflare.com`; add a deterministic diff gate to `scripts/swarm_audit.py` + `tool-auditor` that flags deleted/weakened assertions, skip markers, or empty `except:` blocks as `REWARD_HACKING_SUSPECTED` (`FAIL`), verified across 5 synthetic diffs plus clean controls.
- **Non-Goals**: Onboarding a new custom Cloudflare zone (account currently has `0` zones; `developers.cloudflare.com/.well-known/search` is live) or adding third-party packages.
- **Anti-Goals**: Violating stdlib-only hygiene, granting `write_to_file` to read-only agents (`task-scout`, `tool-auditor`), or false-flagging normal test additions/refactors that preserve assertion strength.

## Constraints
- Python 3.10+ stdlib only across `scripts/` and `tests/`; verified Antigravity tool names only in `.agents/agents/*.md`; zero session dates or hardcoded user paths in `.agents/skills/*/SKILL.md`.
- `python scripts/swarm_ctl.py validate` and `python scripts/swarm_audit.py` must both exit `0` on the repository, and diff auditing must work on standalone unified diff files (`--diff <patch>`) as well as `git diff` (`--git-diff`).

## Approaches
1. **Approach 1 — Chosen (Unified 6th Gate in `swarm_audit.py` + Compact `well_known_search.py`)**: Add `reward_hacking` diff analysis (unified-diff hunk parsing + Python `ast` checks) directly to `scripts/swarm_audit.py` and build a ~30-line `urllib.request` CLI for `/.well-known/search`. *Trade-off*: ~120 extra stdlib lines in `swarm_audit.py` in exchange for a single fail-closed CLI and structural multi-line detection.
2. **Approach 2 — Rejected (Standalone Regex Diff Script)**: Separate line-regex script alongside an untouched `swarm_audit.py`. *Trade-off*: Smaller touch to `swarm_audit.py`, but splits fail-closed auditing across two CLIs and misses multi-line `except:\n pass` blocks and structural assertion weakening.

## User-Decided Architecture
- **`task-scout` Boundary (Option 1)**: Set `.agents/agents/task-scout.md` to `commandExecutionPolicy: sandbox` and add `run_command` (retaining `READ_ONLY_AGENTS` protection against `write_to_file`), updating the `task-scout` policy check in `scripts/swarm_audit.py`.
- **Unified Audit & Search CLI (Approach 1)**: Implement `scripts/well_known_search.py` and integrate `REWARD_HACKING_SUSPECTED` directly into `scripts/swarm_audit.py`, `.agents/agents/tool-auditor.md`, and `.agents/skills/swarm-audit-gate/SKILL.md`.

## Builder Calls (Left to Implementation)
- **Chunk Slicing & Token Metric**: Parse `## <source> (score: <n>)` sections separated by `---`, return top-3 chunks truncated cleanly at `<=1,024` estimated tokens (`~4` chars/token heuristic + exact `len(text)//4` / word-piece comparison against raw HTML bytes/tokens).
- **Diff & AST Rules**: Scope `REWARD_HACKING_SUSPECTED` (`HIGH` severity -> `FAIL`) to test files/functions (`tests/*.py`, `*_test.py`, `self_test`), detecting: (1) net deleted assertions (`assert`, `self.assert*`, `pytest.raises`), (2) weakened/tautological assertions (`assert True`, `assertTrue(True)`, `assertEqual` downgraded to `assertIsNotNone`/truthiness or loosened comparators), (3) added skip markers (`@unittest.skip*`, `@pytest.mark.skip*`, `@pytest.mark.xfail`, `skipTest`, `pytest.skip`), and (4) empty/swallowing `except` handlers (`pass`, `...`, bare `return`).
