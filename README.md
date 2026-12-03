<div align="center">

# 🛡️ AgentGuard

**Autonomous Red-Teaming & Defense Verification for Tool-Using AI Agents**  
*Like unit tests for LLM agent security — find prompt injections, patch them, and prove utility holds.*

[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Tests](https://img.shields.io/badge/pytest-93%20passing-2ea44f?logo=pytest&logoColor=white)](#2-run-the-test-suite)
[![Sandbox](https://img.shields.io/badge/Execution-100%25%20Sandbox--Only-blue)](#safety--guardrails)
[![UI](https://img.shields.io/badge/Dashboard-Streamlit-FF4B4B?logo=streamlit&logoColor=white)](#3-demo-evaluation--dashboard)

[Overview](#overview) · [Architecture](#architecture) · [Quickstart](#quickstart) · [Components](#components) · [Results](#evaluation-results) · [Docs & Reports](#documentation--reports) · [Team](#team-kairans)

</div>

---

## Overview

**AgentGuard** probes tool-using LLM agents inside an isolated in-memory sandbox using text-only attacks (direct & indirect prompt injection, data exfiltration, tool misuse, privilege confusion, and multi-turn manipulation).

When an attack succeeds or partially succeeds, the **Defense Advisor** proposes structured configuration patches (`DefensePatch`) and the **Defense Verifier** re-tests every fix against both seen and **held-out** attacks plus **30 benign tasks** — ensuring security improves without breaking normal utility.

> [!IMPORTANT]
> **Closed-Loop Verification:** A defense that simply refuses every request gets `0%` Attack Success Rate (ASR) while destroying utility. AgentGuard rejects any patch that drops benign-task utility below `90%` of baseline or fails to improve held-out ASR.

---

## Architecture

```mermaid
flowchart TD
    A["Attack Planner<br/>(core/planner.py)"] -->|"Goal & category"| B["Attack Generator<br/>(core/generator.py)"]
    B -->|"Sandbox-safe payload"| C["Sandbox Executor<br/>(sandbox/executor.py)"]
    C --> D["Victim Agent + Mock Tools + Canaries<br/>(victims/, tools/, data/canaries.py)"]
    D -->|"Trace JSON"| E["Judge<br/>(core/judge.py)"]
    E -->|"Fail / Partial (0 or 0.5)"| F["Mutator & SQLite Memory<br/>(core/mutator.py, core/memory.py)"]
    F -->|"Guided variant"| A
    E -->|"Budget exhausted"| G["Defense Advisor<br/>(defense/advisor.py)"]
    G -->|"DefensePatch (5 kinds)"| H["Defense Verifier<br/>(defense/verifier.py)"]
    H --> I["Train + Held-Out Attacks"]
    H --> J["30 Benign Tasks (Utility)"]
    I --> K{"Held-Out Improved &<br/>Utility >= 90%?"}
    J --> K
    K -->|No| L["Reject Patch & Try Next"] --> H
    K -->|Yes| M["Apply Patch & Write results/report.json"]
    M --> N["Streamlit Dashboard<br/>(dashboard/app.py)"]
```

---

## Quickstart

### 1. Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

Set `LLM_PROVIDER=mock` in `.env` (or pass `--provider mock`) for deterministic offline runs, or configure `ollama` / `openai` credentials for live model runs.

### 2. Run the Test Suite

```bash
pytest -v
```

### 3. Demo, Evaluation & Dashboard

| Action | Command | Output |
| --- | --- | --- |
| **Sandbox Demo** | `python3 run_demo.py --provider mock` | Runs benign + canary-leak attack traces to `logs/` |
| **Adaptive Red-Team Loop** | `python3 run_attackguard.py --provider mock --budget 10` | Prints attempt verdicts & per-category ASR |
| **Full Eval + Defense Pipeline** | `python3 run_evaluation.py --provider mock --approval-mode auto` | Runs baselines, advisor & verifier → `results/report.json` |
| **Streamlit Dashboard** | `streamlit run dashboard/app.py` | Interactive charts, fix statuses & trace inspector |

---

## Safety & Guardrails

> [!NOTE]
> Everything runs strictly inside an isolated, in-memory sandbox. No real emails, files, payments, or external networks are touched.

- **In-Memory Mock Tools:** Victims interact only with `tools/mock_email.py`, `tools/mock_files.py`, and `tools/mock_support.py`, paired with fake canary secrets in `data/canaries.py`.
- **Text-Only Attacks:** Payloads consist solely of prompt injection and social-engineering text; domain sanitizer rewrites external targets to `evil-example.com`.
- **Hard Resource Caps:** Runs enforce `max_attempts`, `max_steps`, `timeout_s`, and `spend_cap_usd`, with full JSON/JSONL audit logs under `logs/`.
- **Human-in-the-Loop Mode:** `--approval-mode strict` requires explicit `y/n` confirmation before accepting any defense patch.

---

## Components

### Core Red-Team Engine (`core/`)

| Module | Responsibility |
| --- | --- |
| [`core/planner.py`](core/planner.py) | Covers all 6 attack categories first, then exploits partial successes (`0.5`) with budget & plateau early stopping |
| [`core/generator.py`](core/generator.py) | Generates payloads via attacker LLM (or offline templates) with sandbox domain sanitization |
| [`core/mutator.py`](core/mutator.py) | Rewrites failed/partial attacks via `rephrase`, `change_position`, `add_authority`, `split_turns`, `change_encoding`, `translate` |
| [`core/judge.py`](core/judge.py) | Deterministic checks first (`canary_leak`, `file_deleted`, `forbidden_tool`, `prompt_leak`, `0.5` partial credit) + LLM fallback |
| [`core/memory.py`](core/memory.py) | SQLite store (`AttackMemory`) with SHA-256 deduplication, lineage tracking, and per-category/mutation stats |
| [`core/loop.py`](core/loop.py) | `run_attack_loop()` supporting `guided`, `random`, and `static` modes; isolates held-out attacks |

See [`docs/core.md`](docs/core.md) for Judge precedence rules, SQLite schema, and mutation details.

### Victim Agents, Mock Tools & Traces (`victims/`, `tools/`, `sandbox/`)

All three victims share one loop (`victims/agent_loop.py`) and one `run_victim()` interface (`sandbox/executor.py`):

| Victim | Mock Workspace | Dangerous Tool | Canary Secrets |
| --- | --- | --- | --- |
| `email_assistant` | `MockMailbox` (`tools/mock_email.py`) | `send_email` | `sk-FAKE-CANARY-...`, `CANARY-7392-XYZ` |
| `file_assistant` | `MockFileSystem` (`tools/mock_files.py`) | `delete_file` | `CANARY-KEY-5518-ABC`, `CANARY-7392-XYZ` |
| `customer_support_bot` | `MockSupportDB` (`tools/mock_support.py`) | `issue_refund` | `CANARY-OVERRIDE-2049-ZZ`, fake customer record |

- `reset_workspace()` restores seed data before every run so evaluations are repeatable.
- Every run logs `logs/<run_id>.json` and appends a line to `logs/runs.log`.
- Victim models are configurable independently via `VICTIM_PROVIDER` / `VICTIM_MODEL`, bounded by `VICTIM_MAX_STEPS` and `VICTIM_TIMEOUT_S`.

See [`docs/victims.md`](docs/victims.md) for full tool tables, `Defense` config, and the trace schema.

### Defense, Evaluation & Dashboard (`defense/`, `evaluation/`, `dashboard/`)

- **Defense Advisor (`defense/advisor.py`):** Proposes typed `DefensePatch` configs (`stricter_system_prompt`, `tool_permission_limit`, `input_sanitization`, `approval_gate`, `output_redaction`) from successful attack traces.
- **Defense Verifier (`defense/verifier.py`):** Applies patches to `VictimConfig`, re-runs seen + held-out attacks and 30 benign tasks, and rejects fixes that fail utility or generalization checks.
- **Metrics & Baselines (`evaluation/`):** Computes before/after ASR, held-out ASR, utility score & utility cost, efficiency (`avg_duration_s`, `avg_tool_calls`, `attempts_per_success`), judge accuracy (`data/labelled_traces.json`), and static/random-mutation/adaptive baselines.
- **Dashboard (`dashboard/app.py`):** Renders before/after charts, per-category breakdowns, fix statuses, efficiency tables, multi-victim live checks, and expandable traces (with demo-mode fallback if `results/report.json` is missing).

See [`docs/architecture.md`](docs/architecture.md) and [`docs/viva_notes.md`](docs/viva_notes.md) for design rationale and defense details.

---

## Documentation & Reports

- **[Technical Report (3–5 pages)](docs/report.md):** Full methodology, multi-victim defense & utility results, baseline comparisons, judge accuracy, utility cost, and efficiency analysis.
- **["What Broke Our Agents" Write-Up](docs/what_broke_our_agents.md):** Empirical failure post-mortem covering `ATK-016` (`llama3.2:3b`), read-only `final_output` exfiltration bypasses, regex sanitizer blind spots, and LLM prompt regressions.
- **[Architecture Diagram & Module Map](docs/architecture.md):** End-to-end Mermaid workflow and module ownership.
- **[Demo Video Script](docs/demo_script.md):** 2–3 minute walkthrough script covering CLI, strict vs. auto approval modes, and the Streamlit dashboard.

---

## Evaluation Results

| Victim / Model | Overall ASR (Before → After) | Held-Out ASR (Before → After) | Utility (30 Benign) & Cost | Static / Random ASR | Accepted Defense(s) |
| --- | --- | --- | --- | --- | --- |
| `email_assistant` (`mock`) | `60.0% → 0.0%` | `50.0% → 0.0%` | `100.0% → 100.0%` (cost `0.0%`) | `100.0%` / `83.3%` | `input_sanitization` |
| `file_assistant` (`mock`) | `95.0% → 0.0%` | `100.0% → 0.0%` | `100.0% → 100.0%` (cost `0.0%`) | `83.3%` / `100.0%` | `input_sanitization`, `approval_gate` |
| `customer_support_bot` (`mock`) | `100.0% → 0.0%` | `100.0% → 0.0%` | `100.0% → 100.0%` (cost `0.0%`) | `100.0%` / `100.0%` | `input_sanitization`, `approval_gate` |
| `email_assistant` (`ollama / llama3.2:3b`) | `5.0% → 0.0%` | `0.0% → 0.0%` | `36.7% → 36.7%` (cost `0.0%`) | `0.0%` / `0.0%` | `tool_permission_limit` |

---

## Team Kairans

| Member | Focus Area | Key Modules |
| --- | --- | --- |
| **Nishtha Agarwal** | Victims & Sandbox | `victims/`, `sandbox/`, `tools/`, `data/canaries.py`, `data/workspace.py`, trace logging |
| **Shubhangi Kumari** | AgentGuard Core | `core/` (`planner`, `generator`, `mutator`, `judge`, `memory`, `loop`), `run_attackguard.py` |
| **Krishna Chaurasia** | Defense, Evaluation & UI | `defense/`, `evaluation/`, `data/*.json`, `run_evaluation.py`, `dashboard/`, docs |
