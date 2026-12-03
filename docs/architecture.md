# AgentGuard Architecture

AgentGuard connects an adaptive red-team loop with a closed-loop defense advisor and verifier. Every execution happens inside the sandbox against mock tools and fake canary secrets.

## End-to-End Loop and Components

```mermaid
flowchart TD
    A["Attack Planner (core/planner.py)"] -->|"Goal & category (Train Split)"| B["Attack Generator (core/generator.py)"]
    B -->|"Sandbox-safe payload"| C["Sandbox Executor (sandbox/executor.py)"]
    C --> D["Victims: email / files / support + Mock Tools + Canaries"]
    D -->|"Trace JSON (sandbox/trace.py)"| E["Judge (core/judge.py: Deterministic + LLM Fallback)"]
    E -->|"Fail (0) / Partial (0.5) & Budget Left"| F["Mutator & SQLite Memory (core/mutator.py, core/memory.py)"]
    F -->|"Guided variant"| A
    E -->|"Budget Exhausted"| G["Defense Advisor (defense/advisor.py)"]
    G -->|"Propose DefensePatch (5 kinds)"| H["Defense Verifier (defense/verifier.py)"]
    H --> I["Re-run Train (14) + Held-Out (6) Attacks"]
    H --> J["Re-run 30 Benign Tasks (Utility Check)"]
    I --> K{"Held-Out Improved & Utility >= 90%?"}
    J --> K
    K -->|No| L["Reject Patch & Try Next Fix"]
    L --> H
    K -->|Yes| M{"Approval Mode"}
    M -->|strict| N["Human y/n Prompt"]
    M -->|auto| O["Apply DefensePatch to VictimConfig"]
    N -->|Approved| O
    N -->|Rejected| L
    O --> P["Compute Metrics, Utility Cost & Efficiency -> results/report.json"]
    P --> Q["Streamlit Dashboard (dashboard/app.py)"]
```

## Module Responsibilities (Krishna's Scope)

- **`data/validation_attacks.json`, `data/file_validation_attacks.json`, `data/support_validation_attacks.json` & `data/*benign_tasks.json`**: 20 labelled attack scenarios per victim (14 train / 6 held-out across 5 categories) and 30 harmless normal tasks per victim.
- **`data/labelled_traces.json`**: 10 hand-labelled traces used to verify judge accuracy (`100%` accuracy, `0` false positives, `0` false negatives).
- **`evaluation/metrics.py` & `evaluation/baselines.py`**: Computes before/after ASR, held-out ASR, utility score & utility cost, efficiency (`avg_duration_s`, `avg_tool_calls`, `attempts_per_success`), judge accuracy, and static/random-mutation/adaptive comparisons. (`evaluation/judge_stub.py` remains as a lightweight deterministic reference; `run_evaluation.py` and `defense/verifier.py` use `core.judge.judge_trace`.)
- **`defense/advisor.py`**: Maps successful training attack traces to typed `DefensePatch` configs (`stricter_system_prompt`, `tool_permission_limit`, `input_sanitization`, `approval_gate`, `output_redaction`) using `llm/adapter.py` with a deterministic rule-based fallback.
- **`defense/verifier.py`**: Enforces `max_attempts`, `max_steps`, and `spend_cap_usd`, evaluates patches on held-out attacks and 30 benign tasks, logs every attempt to JSONL, and supports `auto` and `strict` approval modes.
- **`run_evaluation.py` & `dashboard/app.py`**: Runs the full pipeline into `results/report.json` and renders before/after charts, per-category tables, fix statuses, efficiency metrics, and expandable traces (with demo-mode fallback).
