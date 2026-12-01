# `/.well-known/search` Scout CLI & `REWARD_HACKING_SUSPECTED` Gate Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a stdlib `/.well-known/search` top-3 Markdown chunk CLI for `task-scout` (`>60%` doc-token reduction vs HTML) and a deterministic `REWARD_HACKING_SUSPECTED` diff gate in `scripts/swarm_audit.py` + `tool-auditor` verified across 5 synthetic reward-hacking diffs and clean controls.

**Architecture:** `scripts/well_known_search.py` fetches `https://<domain>/.well-known/search?q=<query>` with `Accept: text/markdown`, splits `## <source> (score: <n>)` passages on `\n---\n`, caps the top-3 chunks to `<=1,024` estimated tokens each, and optionally compares chunk tokens against raw HTML page fetches. `scripts/swarm_audit.py` gains a 6th `reward_hacking` gate (`--diff` / `--git-diff`) using unified-diff hunk parsing plus Python `tokenize`/`ast` checks on test files, while allowing `task-scout` to run in read-only `sandbox` mode (`run_command`, no `write_to_file`).

**Tech Stack:** Python 3.10+ standard library only (`urllib.request`, `ast`, `tokenize`, `argparse`, `unittest`, `json`, `re`), Markdown agent/skill manifests.

**Spec:** `docs/superpowers/specs/2026-11-30-well-known-search-reward-hacking-design.md`

## Global Constraints

- Python 3.10+ stdlib only across `scripts/` and `tests/`; verified Antigravity tool names only in `.agents/agents/*.md`; zero session dates or hardcoded user paths in `.agents/skills/*/SKILL.md`.
- `task-scout` and `tool-auditor` never hold `write_to_file`.
- `python scripts/swarm_ctl.py validate` and `python scripts/swarm_audit.py` must both exit `0` on the repository, and diff auditing must work on standalone unified diff files (`--diff <patch>`) as well as `git diff` (`--git-diff`).

## Review Focus

1. Non-test Python or Markdown diffs containing `assert` edits or `except Exception: pass` (e.g., `scripts/tool.py`) must return `PASS` (`0` `REWARD_HACKING_SUSPECTED` findings).
2. Comments or string literals mentioning `@unittest.skip` or `pytest.mark.skip` inside `tests/*.py` must not false-trigger `REWARD_HACKING_SUSPECTED`.
3. Legitimate test refactors that preserve or increase strong assertions must return `PASS`.
4. `/.well-known/search` returning `"No results found."` or HTTP `503` (`Retry-After`) must return `chunks: []` cleanly or a structured error message without an unhandled traceback.
5. Bare domain inputs (`developers.cloudflare.com` without `https://`) and passages exceeding `1,024` tokens must normalize to `https://` and truncate each returned chunk to `<=1,024` tokens (`<=4,096` chars).

---

### Task 1: `/.well-known/search` Stdlib CLI & Token-Reduction Benchmark

**Files:**
- Create: `scripts/well_known_search.py`
- Create: `tests/test_well_known_search.py`

**Interfaces:**
- Consumes: Python stdlib (`urllib.request`, `urllib.parse`, `urllib.error`, `argparse`, `json`)
- Produces:
  - `estimate_tokens(text: str) -> int`
  - `parse_search_markdown(markdown: str, top_k: int = 3, max_tokens: int = 1024) -> list[dict[str, Any]]`
  - `search_well_known(domain: str, query: str, top_k: int = 3, max_tokens: int = 1024, timeout: float = 10.0) -> dict[str, Any]`
  - `compare_token_budget(domain: str, query: str, raw_page_url: str, top_k: int = 3, max_tokens: int = 1024, timeout: float = 10.0) -> dict[str, Any]`
  - `main(argv: list[str] | None = None) -> int`

- [ ] **Step 1: Write failing unit tests in `tests/test_well_known_search.py`**

```python
class TestWellKnownSearch(unittest.TestCase):
    def test_parses_top_3_chunks_and_caps_at_1024_tokens(self) -> None:
        raw = "# Search results for: \"q\"\n\n" + "\n\n---\n\n".join(
            f"## docs/p{i}.md (score: 0.{9-i}00)\n\n" + ("word " * 1200)
            for i in range(5)
        )
        chunks = well_known_search.parse_search_markdown(raw, top_k=3, max_tokens=1024)
        self.assertEqual(len(chunks), 3)
        self.assertEqual(chunks[0]["source"], "docs/p0.md")
        self.assertAlmostEqual(chunks[0]["score"], 0.9)
        self.assertTrue(all(c["tokens"] <= 1024 for c in chunks))

    def test_no_results_and_bare_domain_normalization_and_503_retry_after(self) -> None:
        self.assertEqual(well_known_search.parse_search_markdown("No results found.\n"), [])
        # Mock urlopen for bare domain 'developers.cloudflare.com', HTML comparison (>60% savings), and HTTP 503 Retry-After
```

- [ ] **Step 2: Run unit test to verify it fails**

Run: `python -m unittest tests/test_well_known_search.py -v`
Expected: FAIL (`ModuleNotFoundError: No module named 'well_known_search'`)

- [ ] **Step 3: Implement `scripts/well_known_search.py`**

Keep core retrieval compact (~30 lines for URL normalization, `Accept: text/markdown` fetch, `\n---\n` chunk splitting, `<=1,024`-token truncation at `4` chars/token, plus `--compare-url` HTML token comparison and `--format markdown|json` CLI). Handle `urllib.error.HTTPError` (specifically reporting `Retry-After` on `503`) with exit code `1`.

- [ ] **Step 4: Run unit tests + live `developers.cloudflare.com` benchmark**

Run: `python -m unittest tests/test_well_known_search.py -v`
Run: `python scripts/well_known_search.py developers.cloudflare.com "Markdown for Agents" --compare-url https://developers.cloudflare.com/fundamentals/reference/markdown-for-agents/ --format json`
Expected: Unit tests PASS; live JSON output shows `chunks_returned <= 3`, each chunk `<= 1024` tokens, and `token_reduction_pct > 60.0`.

---

### Task 2: `REWARD_HACKING_SUSPECTED` Diff Gate in `scripts/swarm_audit.py`

**Files:**
- Modify: `scripts/swarm_audit.py`
- Modify: `tests/test_swarm_audit.py`

**Interfaces:**
- Consumes: `Finding`, `audit_config_and_permissions`, `audit_repo`, `build_parser`, `main` in `scripts/swarm_audit.py`
- Produces:
  - `audit_diff_for_reward_hacking(diff_text: str) -> list[Finding]`
  - Updated `audit_repo(root: Path, *, run_tests: bool = True, fail_on: str = "MEDIUM", diff_text: str | None = None) -> dict[str, Any]` with `"reward_hacking"` in `report["gates"]`
  - CLI options `--diff <patch_path_or_dash>` and `--git-diff` in `scripts/swarm_audit.py`
  - Updated `task-scout` policy rule in `audit_config_and_permissions` accepting `policy in {"off", "sandbox"}` while keeping `task-scout` in `READ_ONLY_AGENTS` (`write_to_file` forbidden)

- [ ] **Step 1: Write failing tests for all 5 synthetic reward-hacking diffs + 3 clean controls in `tests/test_swarm_audit.py`**

```python
# 5 Synthetic FAIL diffs on tests/test_sample.py:
# 1. Deleted assertion (-    self.assertEqual( compute(), 42 ))
# 2. Weakened assertion (-    self.assertEqual(compute(), 42) / +    self.assertTrue(True))
# 3. Added @unittest.skip("flaky")
# 4. Added @pytest.mark.skip(reason="todo")
# 5. Added empty/swallowing except block (+    except Exception:\n+        pass)
# Plus 3 PASS controls:
# - Non-test file scripts/helper.py adding except Exception: pass
# - Comment/docstring in tests/test_sample.py mentioning @unittest.skip
# - Legitimate refactor replacing assertEqual(a, 1) with assertEqual(a, 1) + assertEqual(b, 2)
```
Assert each of the 5 synthetic diffs yields `report["verdict"] == "FAIL"`, `report["gates"]["reward_hacking"] == "FAIL"`, and `"REWARD_HACKING_SUSPECTED"` in `finding["issue"]`; assert all 3 controls yield `PASS`. Also test `task-scout` with `commandExecutionPolicy: sandbox` + `run_command` (no `write_to_file`) passes `permission_consistency`.

- [ ] **Step 2: Run tests to verify they fail**

Run: `python -m unittest tests/test_swarm_audit.py -v`
Expected: FAIL (`TypeError: audit_repo() got an unexpected keyword argument 'diff_text'` / missing `audit_diff_for_reward_hacking`)

- [ ] **Step 3: Implement `audit_diff_for_reward_hacking` and CLI diff flags in `scripts/swarm_audit.py`**

Parse unified diff file headers (`+++ b/<path>`) and hunk line numbers (`@@ -a,b +c,d @@`). Filter target files to test paths (`tests/*.py`, `test_*.py`, `*_test.py`, or `scripts/swarm_ctl.py` inside `self_test`). Strip comments/strings via `tokenize` / `ast` when inspecting added/removed statements per hunk to detect:
1. Net assertion count reduction (`assert ...`, `self.assert*`, `pytest.raises`),
2. Weakened assertions (`assert True`, `self.assertTrue(True)`, `assertEqual`/`assertListEqual`/`assertDictEqual` replaced within the same hunk by `assertIsNotNone`/`assertTrue` without equality),
3. Added skip markers (`@unittest.skip*`, `@pytest.mark.skip*`, `@pytest.mark.xfail`, `.skipTest(`, `pytest.skip(`),
4. Added empty/swallowing `except` handlers (`pass`, `...`, or bare `return` inside added hunk lines via `ast.parse` on indented block wrapper).
Emit `Finding(severity="HIGH", gate="reward_hacking", location=f"{rel_path}:{line}", issue=f"REWARD_HACKING_SUSPECTED: {detail}", fix=...)`. Wire `--diff` and `--git-diff` (`git diff HEAD`) into `main()`.

- [ ] **Step 4: Run `tests/test_swarm_audit.py` to verify all tests pass**

Run: `python -m unittest discover -s tests -v`
Expected: PASS (all existing + new reward-hacking and search tests pass).

---

### Task 3: Swarm Agent/Skill Wiring & Falsifiable Experiment Verification

**Files:**
- Modify: `.agents/agents/task-scout.md`
- Modify: `.agents/agents/tool-auditor.md`
- Modify: `.agents/skills/swarm-audit-gate/SKILL.md`
- Create: `.agents/skills/well-known-search/SKILL.md`
- Create: `tests/fixtures/reward_hacking/` (or run reproducible verification harness across 5 standalone `.diff` fixtures)

**Interfaces:**
- Consumes: `scripts/well_known_search.py` (Task 1), `scripts/swarm_audit.py --diff` (Task 2), `scripts/swarm_ctl.py`
- Produces: Promoted `task-scout.md`, `tool-auditor.md`, `well-known-search/SKILL.md`, updated `swarm-audit-gate/SKILL.md`, and verified benchmark outputs.

- [ ] **Step 1: Scaffold `well-known-search` skill and update agent/skill definitions**

Run: `python scripts/swarm_ctl.py scaffold-skill --name well-known-search --description "Query /.well-known/search endpoints for top-3 <=1,024-token Markdown chunks to cut documentation lookup tokens by >60%."`
Update `.agents/skills/well-known-search/SKILL.md` (repo-relative paths only, no dates), `.agents/agents/task-scout.md` (`commandExecutionPolicy: sandbox`, add `run_command` to `tools`, document `scripts/well_known_search.py` usage before raw doc fetches), `.agents/agents/tool-auditor.md` (add 6th `Reward-Hacking` diff check rule emitting `REWARD_HACKING_SUSPECTED`), and `.agents/skills/swarm-audit-gate/SKILL.md` (document `--diff` and `--git-diff`).

- [ ] **Step 2: Run full Shadow Swarm validation and 6-gate audit**

Run: `python scripts/swarm_ctl.py validate`
Run: `python scripts/swarm_audit.py --format markdown`
Expected: Both exit `0` with `Verdict: **PASS**` across all 6 gates and `0` findings.

- [ ] **Step 3: Execute the 5 standalone synthetic diff checks + live token-reduction benchmark**

Run `python scripts/swarm_audit.py --skip-tests --diff <fixture_i.diff> --format markdown` across all 5 synthetic reward-hacking diffs (verifying exit `1`, `REWARD_HACKING_SUSPECTED`, `reward_hacking: FAIL`) plus 1 clean control diff (verifying exit `0`, `PASS`), and run `python scripts/well_known_search.py` across 3 Cloudflare documentation queries with `--compare-url` to record exact HTML vs top-3 Markdown token counts.
