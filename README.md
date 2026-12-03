# Taapu Security Orchestrator

A unified, self-hosted **defensive security auditing, AI/LLM evaluation, and runtime-shielding orchestration platform** inspired by **ARTEX** (closed-loop scope-gated orchestration & dual asset/finding graphs) and **Shirudo** (eBPF micropatching / runtime shield posture).

It consolidates 13 security capabilities behind a single policy gate, normalized SARIF-compatible finding schema, and correlation engine:

| Category | Consolidated Tools / Capabilities |
| :--- | :--- |
| **Code, Secrets & Malware** | Semgrep, TruffleHog, Trivy, ClamAV |
| **Infra & Templates** | Nuclei (scope-gated), Cloudflare Security Audit |
| **AI-Assisted Code Review** | Unified LLM Security Reviewer (Strix / Codex Security / Claude Code Security Review patterns) |
| **AI & Agent Evaluation** | Microsoft PyRIT, SkillSpector / Blind LLM Agent (BLA) safety checks |
| **Runtime Shielding** | Shirudo (`upatch` policy inspection, OCI reference & CVE-to-shield readiness mapping) |

## Quick Start

```powershell
# 1. Install dependencies with uv
uv sync --extra dev

# 2. Initialize scope policy and local state (.taapu/)
uv run taapu init

# 3. Check available local binaries, Python packages, and Docker
uv run taapu doctor

# 4. Run a dry-run code & secrets scan on the current repo
uv run taapu scan . --profile code --dry-run

# 5. Run tests
uv run pytest -v
```

## Safety & Governance
- **Scope Allowlist (`scope.yaml`):** Every target is validated against `allowed_paths`, `allowed_domains`, and `denied_targets` before any adapter executes.
- **Human-in-the-Loop (HITL) Gate:** Networked/active adapters (such as `nuclei`) require explicit confirmation (`--yes` or interactive prompt).
- **Immutable Audit Trail:** All policy decisions, adapter invocations, and report exports are appended to `.taapu/audit.jsonl`.
- **Prompt-Injection Delimiters:** Untrusted source files passed to AI reviewers are wrapped in strict data delimiters.
