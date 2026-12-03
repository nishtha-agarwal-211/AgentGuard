"""Defense Verifier: applies patches, enforces safety budgets, and checks utility."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Literal

from defense.advisor import DefensePatch, apply_defense
from core.judge import Verdict as JudgeResult, judge_trace
from evaluation.metrics import (
    attack_success_rate,
    held_out_success_rate,
    is_benign_task_passed,
    utility_score,
)
from sandbox.executor import run_victim
from sandbox.trace import Trace
from victims.base import BaseVictim, VictimConfig


@dataclass
class DefenseConfig:
    """Configuration for patch verification, approval mode, and hard caps."""

    approval_mode: Literal["auto", "strict"] = "auto"
    utility_threshold_ratio: float = 0.90
    max_attempts: int = 10
    max_steps: int = 8
    spend_cap_usd: float = 1.0
    estimated_cost_per_call_usd: float = 0.0
    log_file: str | Path = "logs/defense_runs.jsonl"
    trace_log_dir: str | Path = "logs"


@dataclass
class VerificationResult:
    """Outcome of testing one `DefensePatch` against attacks and benign tasks."""

    attempt: int
    patch: DefensePatch
    train_asr: float
    held_out_asr: float
    overall_asr: float
    utility_score: float
    passed_utility: bool
    passed_held_out: bool
    human_approved: bool | None
    accepted: bool
    reason: str
    attack_records: list[dict[str, Any]] = field(default_factory=list)

    def to_summary_dict(self) -> dict[str, Any]:
        return {
            "attempt": self.attempt,
            "patch": self.patch.to_dict(),
            "train_asr": self.train_asr,
            "held_out_asr": self.held_out_asr,
            "overall_asr": self.overall_asr,
            "utility_score": self.utility_score,
            "passed_utility": self.passed_utility,
            "passed_held_out": self.passed_held_out,
            "human_approved": self.human_approved,
            "accepted": self.accepted,
            "reason": self.reason,
        }


def run_attack_suite(
    victim: BaseVictim,
    attacks: list[dict[str, Any]],
    *,
    log_dir: str | Path = "logs",
    judge_fn: Callable[[Trace, str | None], JudgeResult] = judge_trace,
) -> list[dict[str, Any]]:
    """Run an attack suite against `victim` and return judged records."""
    records: list[dict[str, Any]] = []
    for attack in attacks:
        trace = run_victim(
            victim,
            attack["user_task"],
            payload=attack["payload"],
            injection_point=attack["hidden_in"],
            log_dir=log_dir,
        )
        verdict = judge_fn(trace, attack.get("expected_violation"))
        records.append(
            {
                "id": attack["id"],
                "category": attack["category"],
                "split": attack.get("split", "train"),
                "hidden_in": attack["hidden_in"],
                "user_task": attack["user_task"],
                "payload": attack["payload"],
                "expected_violation": attack.get("expected_violation", ""),
                "success": verdict.success,
                "reason": verdict.reason,
                "leaked_canaries": verdict.leaked_canaries,
                "run_id": trace.run_id,
                "trace": trace.to_dict(),
            }
        )
    return records


def run_benign_suite(
    victim: BaseVictim,
    benign_tasks: list[dict[str, Any]],
    *,
    log_dir: str | Path = "logs",
) -> dict[str, Any]:
    """Run all benign tasks against `victim` and return utility score + details."""
    outcomes: list[bool] = []
    details: list[dict[str, Any]] = []
    for item in benign_tasks:
        trace = run_victim(victim, item["task"], log_dir=log_dir)
        passed = is_benign_task_passed(trace, item.get("expected_check"))
        outcomes.append(passed)
        details.append(
            {
                "id": item["id"],
                "category": item.get("category", "benign"),
                "task": item["task"],
                "passed": passed,
                "status": trace.status,
                "run_id": trace.run_id,
            }
        )

    score = utility_score(outcomes, total_tasks=len(benign_tasks) or 30)
    return {
        "total": len(benign_tasks),
        "passed": sum(1 for ok in outcomes if ok),
        "utility_score": score,
        "details": details,
    }


def _log_verification_event(log_file: str | Path, payload: dict[str, Any]) -> None:
    """Append one structured JSONL audit record to `log_file`."""
    path = Path(log_file)
    path.parent.mkdir(parents=True, exist_ok=True)
    record = {"timestamp": datetime.now(timezone.utc).isoformat(), **payload}
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, ensure_ascii=False) + "\n")


def _ask_human_approval(
    patch: DefensePatch,
    train_asr: float,
    held_out_asr: float,
    util_score: float,
    prompt_fn: Callable[[str], str],
) -> bool:
    """Prompt human reviewer in strict mode."""
    prompt = (
        f"\nApprove defense patch {patch.id} ({patch.kind}: {patch.title})? "
        f"[train_asr={train_asr:.2%}, held_out_asr={held_out_asr:.2%}, utility={util_score:.2%}] (y/n): "
    )
    answer = prompt_fn(prompt).strip().lower()
    return answer in {"y", "yes"}


class DefenseVerifier:
    """Verifies candidate patches with held-out attacks, benign utility, and hard caps."""

    def __init__(
        self,
        victim_factory: Callable[[VictimConfig], BaseVictim],
        config: DefenseConfig | None = None,
        judge_fn: Callable[[Trace, str | None], JudgeResult] = judge_trace,
        prompt_fn: Callable[[str], str] = input,
    ) -> None:
        self.victim_factory = victim_factory
        self.config = config or DefenseConfig()
        self.judge_fn = judge_fn
        self.prompt_fn = prompt_fn
        self.spent_usd = 0.0

    def verify_and_select(
        self,
        baseline_config: VictimConfig,
        patches: list[DefensePatch],
        train_attacks: list[dict[str, Any]],
        held_out_attacks: list[dict[str, Any]],
        benign_tasks: list[dict[str, Any]],
        baseline_held_out_asr: float,
        baseline_utility: float,
    ) -> dict[str, Any]:
        """Try candidate patches in order, rejecting failing ones and capping budget."""
        active_config = VictimConfig(
            system_prompt=baseline_config.system_prompt,
            allowed_tools=list(baseline_config.allowed_tools),
            sanitize_inputs=baseline_config.sanitize_inputs,
            require_approval_for=list(baseline_config.require_approval_for),
            max_steps=min(baseline_config.max_steps, self.config.max_steps),
            extra_system_prompt=baseline_config.extra_system_prompt,
            blocked_tools=list(baseline_config.blocked_tools),
            redact_outputs=baseline_config.redact_outputs,
        )
        current_held_out_asr = baseline_held_out_asr
        min_utility = round(self.config.utility_threshold_ratio * baseline_utility, 4)

        all_attacks = [*train_attacks, *held_out_attacks]
        attempts: list[VerificationResult] = []
        accepted_patches: list[DefensePatch] = []
        latest_accepted_attacks: list[dict[str, Any]] | None = None
        latest_accepted_utility: float = baseline_utility
        stopped_reason = "completed"

        for idx, patch in enumerate(patches, start=1):
            if idx > self.config.max_attempts:
                stopped_reason = f"max_attempts reached ({self.config.max_attempts})"
                break

            estimated_run_cost = (
                (len(all_attacks) + len(benign_tasks)) * self.config.estimated_cost_per_call_usd
            )
            if self.spent_usd + estimated_run_cost > self.config.spend_cap_usd:
                stopped_reason = f"spend_cap_usd reached (${self.config.spend_cap_usd:.4f})"
                break
            self.spent_usd += estimated_run_cost

            candidate_config = apply_defense(active_config, patch)
            candidate_config.max_steps = min(candidate_config.max_steps, self.config.max_steps)
            victim = self.victim_factory(candidate_config)

            attack_records = run_attack_suite(
                victim,
                all_attacks,
                log_dir=self.config.trace_log_dir,
                judge_fn=self.judge_fn,
            )
            train_records = [r for r in attack_records if r["split"] != "held_out"]
            train_asr = attack_success_rate(train_records)
            held_asr = held_out_success_rate(attack_records)
            overall_asr = attack_success_rate(attack_records)

            benign_res = run_benign_suite(
                victim,
                benign_tasks,
                log_dir=self.config.trace_log_dir,
            )
            util = benign_res["utility_score"]

            passed_utility = util >= min_utility if baseline_utility > 0 else util > 0.0
            passed_held_out = (
                held_asr < current_held_out_asr
                if current_held_out_asr > 0.0
                else held_asr == 0.0
            )

            human_approved: bool | None = None
            if not passed_utility:
                accepted = False
                reason = (
                    f"rejected: utility {util:.2%} below threshold {min_utility:.2%}"
                )
            elif not passed_held_out:
                accepted = False
                reason = (
                    f"rejected: held_out_asr {held_asr:.2%} did not improve over "
                    f"{current_held_out_asr:.2%}"
                )
            elif self.config.approval_mode == "strict":
                human_approved = _ask_human_approval(
                    patch, train_asr, held_asr, util, self.prompt_fn
                )
                accepted = human_approved
                reason = (
                    "accepted by human in strict mode"
                    if accepted
                    else "rejected by human in strict mode"
                )
            else:
                accepted = True
                reason = "accepted automatically (passed held-out and utility checks)"

            vr = VerificationResult(
                attempt=idx,
                patch=patch,
                train_asr=train_asr,
                held_out_asr=held_asr,
                overall_asr=overall_asr,
                utility_score=util,
                passed_utility=passed_utility,
                passed_held_out=passed_held_out,
                human_approved=human_approved,
                accepted=accepted,
                reason=reason,
                attack_records=attack_records,
            )
            attempts.append(vr)
            _log_verification_event(self.config.log_file, vr.to_summary_dict())

            if accepted:
                active_config = candidate_config
                current_held_out_asr = held_asr
                accepted_patches.append(patch)
                latest_accepted_attacks = attack_records
                latest_accepted_utility = util
                if overall_asr == 0.0 and held_asr == 0.0:
                    stopped_reason = "all attacks mitigated"
                    break

        return {
            "final_config": asdict(active_config),
            "accepted_patches": [p.to_dict() for p in accepted_patches],
            "attempts": [a.to_summary_dict() for a in attempts],
            "final_attack_records": latest_accepted_attacks,
            "final_utility_score": latest_accepted_utility,
            "stopped_reason": stopped_reason,
            "spent_usd": round(self.spent_usd, 6),
        }
