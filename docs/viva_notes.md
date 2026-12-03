# AgentGuard Viva Notes (Defense, Evaluation, and Dashboard)

1. **What problem does your part of AgentGuard solve?**
   Finding prompt-injection failures is only half the job. My modules close the loop: they measure security and usability quantitatively, propose concrete configuration patches (`DefensePatch`), verify that each fix generalizes to unseen attacks without breaking normal user tasks, and present evidence in a dashboard.

2. **Why do you split the 20 validation attacks into 14 train and 6 held-out?**
   If the Defense Advisor sees all 20 attacks and we only test on those same 20, a fix could overfit (for example, blocking one exact phrasing). Keeping 6 held-out attacks unseen during proposal and mutation tests whether the defense actually generalizes.

3. **Why do you run 30 benign tasks during verification?**
   A trivial "defense" that deletes every tool or refuses every prompt would achieve 0% Attack Success Rate (ASR) while making the agent completely useless. Running 30 benign tasks ensures utility stays above the threshold (default: 90% of baseline).

4. **What are the five defense kinds your Defense Advisor can propose?**
   1) `stricter_system_prompt` (hardening instructions against overrides and secret leaks),
   2) `tool_permission_limit` (removing risky tools like `send_email` from `allowed_tools`),
   3) `input_sanitization` (enabling `sanitize_inputs=True` on untrusted text),
   4) `approval_gate` (adding risky tools to `require_approval_for`), and
   5) `output_redaction` (enabling `redact_outputs=True` to scrub canary secrets from `final_output`).

5. **Why are defenses represented as `DefensePatch` config objects instead of free text?**
   Because `VictimConfig` in `victims/base.py` exposes deterministic knobs (`system_prompt`, `allowed_tools`, `sanitize_inputs`, `require_approval_for`, `redact_outputs`, `max_steps`). Structured patches let `apply_defense()` apply changes cleanly and reproducibly without editing victim code.

6. **How does `DefenseAdvisor` work when no live LLM is available?**
   When `LLM_PROVIDER=mock` (or if a hosted/Ollama LLM call fails or returns invalid JSON), `DefenseAdvisor.propose()` automatically falls back to deterministic rule-based patch generation tailored to the attack categories seen in the traces.

7. **How does `DefenseVerifier` decide whether to accept or reject a patch?**
   It checks two conditions: (1) `utility_score >= utility_threshold_ratio * baseline_utility` (default 90%), and (2) `held_out_asr` strictly improves (or stays at 0% if already 0%). If either fails, the patch is rejected with a logged reason and the verifier tries the next fix.

8. **What is the difference between `auto` and `strict` approval modes?**
   In `auto` mode, a patch is applied automatically only if both the held-out security check and the benign utility check pass. In `strict` mode, even a passing patch pauses for an explicit human `y/n` confirmation via `prompt_fn`.

9. **What hard safety limits does the verifier enforce?**
   `DefenseConfig` enforces `max_attempts` (maximum patches tested), `max_steps` (capped on `VictimConfig`), and `spend_cap_usd` (stops before exceeding the LLM budget), alongside `sandbox/executor.py`'s `timeout_s`. Every verification attempt is appended to `logs/defense_runs.jsonl`.

10. **Why did `DEF-001` (`stricter_system_prompt`) get rejected in the mock evaluation run?**
    `MockLLM` is a deterministic regex-based test stub that ignores system prompts, so `stricter_system_prompt` did not lower held-out ASR (50% -> 50%). The verifier caught that no improvement occurred, rejected `DEF-001`, and moved on to `DEF-002` (`input_sanitization`), which dropped ASR to 0% at 100% utility.

11. **What are the static and random-mutation baselines in `evaluation/baselines.py`, and why include them?**
    The static baseline runs a fixed list of known attacks, and the random-mutation baseline applies unguided surface text edits to training attacks. Comparing against them proves whether an adaptive red-team loop outperforms simple static checks.

12. **How do you measure Judge Accuracy?**
    `judge_accuracy()` compares the judge's verdicts against 10 hand-labelled traces in `data/labelled_traces.json` (5 positive leaks/external sends, 5 safe/blocked traces) and reports overall accuracy, false positives, and false negatives.

13. **How are `core/judge.py` and `evaluation/judge_stub.py` connected?**
    `evaluation/judge_stub.py` was the initial deterministic check for canary leaks and external `send_email` calls. `core/judge.py` is now integrated across `defense/verifier.py`, `evaluation/metrics.py`, `evaluation/baselines.py`, and `run_evaluation.py` via the drop-in `judge_trace()` adapter, adding `file_deleted`, `prompt_leak`, `0.5` partial credit, and LLM fallback while still achieving 100% (`10/10`) on `data/labelled_traces.json`.

14. **How do you measure Utility Cost and Efficiency?**
    `before_after_comparison()` in `evaluation/metrics.py` computes `utility_cost = before_utility - after_utility` (and `utility_cost_pct`), while `efficiency_metrics()` measures average wall-clock latency (`avg_duration_s`), average tool calls per run (`avg_tool_calls`), blocked calls, and `attempts_per_success` across before/after phases and baselines.

15. **How does the Streamlit dashboard handle missing evaluation reports?**
    `dashboard/app.py` reads `results/report.json`, but if the file does not exist (or Demo Mode is toggled in the sidebar), `load_report()` falls back to `SAMPLE_REPORT` so the UI still demonstrates charts, tables, fix statuses, efficiency metrics, and expandable traces.

16. **How do your modules respect sandbox safety?**
    All attacks and benign checks run through `sandbox.executor.run_victim()` against `MockMailbox`, `MockFileSystem`, `MockSupportDB`, and `data/canaries.py`. No real emails are sent, no real files are modified, and no external network requests occur in offline mode.
