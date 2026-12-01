# Shadow Swarm - Antigravity Starter Kit

A clean-slate, self-improving Antigravity agent swarm implementing the closed loop:
**Discover (`task-scout`) -> Build (`tool-smith`) -> Audit (`tool-auditor`) -> Standardize (`workflow-optimizer`) -> Orchestrate & Federate (`shadow-orchestrator`, `federation-bridge`)**.

## Quickstart (Drop-In Setup)

1. **Install locally (per-repo) or globally**:
   - **Per-repo**: Unzip directly into your project root so `.agents/`, `AGENTS.md`, `protocols/`, and `scripts/` sit at the top level.
   - **Global (all projects)**: Copy `.agents/agents/*` to `~/.gemini/config/agents/`, `.agents/skills/*` to `~/.gemini/config/skills/`, and `AGENTS.md` to `~/.gemini/config/AGENTS.md`.
2. **Verify the kit (zero dependencies, Python 3.10+)**:
   ```bash
   python3 scripts/swarm_ctl.py self-test
   python3 scripts/swarm_ctl.py validate
   python3 scripts/swarm_ctl.py check-manifest protocols/example-swarm-manifest.json
   ```
3. **Launch your Shadow Orchestrator in Antigravity**:
   ```bash
   agy --agent shadow-orchestrator
   ```
   Example first prompt:
   > *"Use task-scout to identify the top 3 repetitive workflows in this repo, have tool-smith build a CLI for #1, audit it with tool-auditor, and package it into a skill with workflow-optimizer."*

## Expanding the Swarm
- **Spawn a new specialist agent**:
  ```bash
  python3 scripts/swarm_ctl.py scaffold-agent --name iot-home-bridge --model flash --policy sandbox --description "Bridges Home Assistant webhooks into normalized Shadow Swarm events."
  ```
- **Spawn a new on-demand skill**:
  ```bash
  python3 scripts/swarm_ctl.py scaffold-skill --name research-digest --description "Compiles primary-source technical research briefs."
  ```
- **Re-validate before running**:
  ```bash
  python3 scripts/swarm_ctl.py validate
  ```

## Inter-User Swarm Federation & IoT Interface
- Customize `protocols/example-swarm-manifest.json` with your own `swarm_id`, endpoint, and Ed25519 public key to publish least-privilege capabilities to peer users' swarms.
- Normalize MQTT, Home Assistant, or internet webhook payloads to `protocols/iot-event-bus.schema.json` before routing to `federation-bridge`.
- All physical IoT actuation, external messaging, payments, and untrusted peer-swarm requests stay gated at **Trust Tier 2** (explicit human approval) by default.
