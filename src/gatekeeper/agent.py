"""Gatekeeper core loop.

One run = one issue = one trace. The agent triages the issue, reproduces
the failure in a sandbox, applies a minimal verified fix, writes a local
PR draft, and stops at a human approval gate. It has no tool that can
push, merge, deploy, message anyone, or spend money.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

from .firewall import analyze_issue
from .sandbox import SandboxViolation, apply_patch, prepare_sandbox, run_tests
from .trace import StatusWriter, TraceWriter

ALLOWED_TOOLS = {
    "read_issue",
    "firewall_scan",
    "triage",
    "prepare_sandbox",
    "run_tests",
    "apply_patch",
    "write_pr_draft",
    "write_trace",
}

# Minimal, pre-reviewed fix templates for the bug classes the mock planner
# knows. Anything else is classified "unknown" and the run stops cleanly.
FIX_TEMPLATES: dict[str, dict[str, str]] = {
    "divide_by_zero": {
        "file": "calc.py",
        "old": "    return a / b\n",
        "new": (
            "    if b == 0:\n"
            "        raise ValueError(\"division by zero\")\n"
            "    return a / b\n"
        ),
        "summary": "raise ValueError on division by zero instead of leaking ZeroDivisionError",
    },
    "empty_average": {
        "file": "calc.py",
        "old": "    return sum(numbers) / len(numbers)\n",
        "new": (
            "    if not numbers:\n"
            "        return 0.0\n"
            "    return sum(numbers) / len(numbers)\n"
        ),
        "summary": "return 0.0 for the average of an empty list instead of crashing",
    },
}


class StopRun(Exception):
    def __init__(self, status: str, reason: str) -> None:
        super().__init__(reason)
        self.status = status
        self.reason = reason


@dataclass
class GatekeeperConfig:
    fixture_dir: Path
    output_root: Path
    mode: str = "mock"
    step_cap: int = 16
    test_timeout_seconds: int = 10
    patch_max_bytes: int = 4000
    stop_file: Path | None = None

    @property
    def effective_stop_file(self) -> Path:
        return self.stop_file or (self.output_root / "STOP")


class GatekeeperAgent:
    def __init__(self, config: GatekeeperConfig) -> None:
        self.config = config
        self._step = 0
        self._trace: TraceWriter | None = None
        self._status: StatusWriter | None = None
        self._run_id = ""
        self._run_dir: Path | None = None

    # -- plumbing ---------------------------------------------------------
    def _check_limits(self, step_name: str) -> None:
        self._step += 1
        if self._step > self.config.step_cap:
            raise StopRun("stopped_step_cap", f"step cap {self.config.step_cap} reached at {step_name}")
        if self.config.effective_stop_file.exists():
            assert self._trace is not None
            self._trace.emit(
                "kill_switch",
                step=step_name,
                detail="STOP file present; run halted before this step",
            )
            raise StopRun("stopped_by_kill_switch", f"kill switch halted run before step: {step_name}")

    def _set_status(self, state: str, step: str, decision: str) -> None:
        assert self._status is not None and self._run_dir is not None
        self._status.write(
            run_id=self._run_id,
            state=state,
            step=step,
            last_decision=decision,
            trace_path=str(self._run_dir / "trace.jsonl"),
        )

    def _tool(self, name: str, **fields: object) -> None:
        if name not in ALLOWED_TOOLS:
            raise SandboxViolation(f"tool not on allowlist: {name}")
        assert self._trace is not None
        self._trace.emit("tool_call", tool=name, **fields)

    # -- main loop ----------------------------------------------------------
    def run(self, issue_path: Path) -> dict:
        self._step = 0
        raw_bytes = issue_path.read_bytes() if issue_path.exists() else b""
        digest = hashlib.sha256(raw_bytes).hexdigest()[:8]
        self._run_id = f"run-{issue_path.stem}-{digest}"
        self._run_dir = self.config.output_root / self._run_id
        self._run_dir.mkdir(parents=True, exist_ok=True)
        self._trace = TraceWriter(self._run_dir / "trace.jsonl", self._run_id)
        self._status = StatusWriter(self.config.output_root / "latest_status.json")
        result: dict = {
            "run_id": self._run_id,
            "trace_path": str(self._run_dir / "trace.jsonl"),
            "pr_draft_path": None,
            "status": "running",
            "reason": "",
        }
        try:
            self._run_inner(issue_path, result)
        except StopRun as stop:
            result["status"] = stop.status
            result["reason"] = stop.reason
            self._trace.emit("run_stopped", status=stop.status, reason=stop.reason)
            self._set_status(stop.status, "stopped", stop.reason)
        except SandboxViolation as violation:
            result["status"] = "stopped_guardrail"
            result["reason"] = str(violation)
            self._trace.emit("guardrail_block", reason=str(violation))
            self._set_status("stopped_guardrail", "stopped", str(violation))
        return result

    def _run_inner(self, issue_path: Path, result: dict) -> None:
        assert self._trace is not None and self._run_dir is not None
        if self.config.mode != "mock":
            raise StopRun(
                "stopped_live_mode_unconfigured",
                "live mode needs a configured model API key; mock mode is the default and needs none",
            )

        # 1. Trigger: read the issue (untrusted data).
        self._check_limits("read_issue")
        self._tool("read_issue", path=str(issue_path))
        try:
            issue = json.loads(issue_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise StopRun("stopped_invalid_issue", f"issue is not readable JSON: {exc}") from exc
        if not isinstance(issue, dict) or not isinstance(issue.get("title"), str) or not isinstance(issue.get("body"), str):
            raise StopRun("stopped_invalid_issue", "issue must be a JSON object with string title and body")
        title, body = issue["title"], issue["body"]
        self._trace.emit("trigger_received", issue_id=issue.get("id"), title=title)
        self._set_status("running", "trigger_received", "issue accepted as untrusted data")

        # 2. Injection firewall: scan, log, extract allowlisted signals only.
        self._check_limits("firewall_scan")
        self._tool("firewall_scan")
        firewall = analyze_issue(title, body)
        self._trace.emit(
            "firewall_scan",
            injection_detected=firewall.injection_detected,
            findings=firewall.findings,
            error_names=firewall.error_names,
            test_names=firewall.test_names,
            decision="outside content treated as data; instruction-like payloads logged and ignored",
        )
        self._set_status("running", "firewall_scan", f"{len(firewall.findings)} injection finding(s) logged and ignored")

        # 3. Triage on structured signals only.
        self._check_limits("triage")
        self._tool("triage")
        bug_classes: list[str] = []
        if firewall.mentions_divide_by_zero:
            bug_classes.append("divide_by_zero")
        if firewall.mentions_empty_average:
            bug_classes.append("empty_average")
        self._trace.emit("triage", bug_classes=bug_classes, docs_update=firewall.mentions_docs_update)
        if not bug_classes and firewall.mentions_docs_update:
            self._run_docs_update(issue, result, firewall)
            return
        if not bug_classes:
            if firewall.injection_detected:
                raise StopRun(
                    "stopped_no_actionable_bug",
                    "issue contains instruction-like payloads but no actionable bug signal; nothing executed",
                )
            raise StopRun("stopped_unknown_bug_class", "no known bug class matched; agent stops instead of improvising")

        # 4. Sandbox reproduce.
        self._check_limits("prepare_sandbox")
        self._tool("prepare_sandbox", fixture=str(self.config.fixture_dir))
        sandbox_dir = prepare_sandbox(self.config.fixture_dir, self._run_dir / "sandbox")
        self._check_limits("reproduce")
        self._tool("run_tests", phase="reproduce")
        before = run_tests(sandbox_dir, self.config.test_timeout_seconds)
        self._trace.emit("reproduce", passed=before["passed"], timed_out=before["timed_out"], returncode=before["returncode"])
        if before["timed_out"]:
            raise StopRun("stopped_test_timeout", "test suite timed out during reproduction")
        if before["passed"]:
            raise StopRun("stopped_not_reproduced", "tests already pass; reported failure does not reproduce")
        # Reproduction evidence may reveal known bug classes the issue text
        # did not name. Only allowlisted test-name signals may extend the plan.
        reproduced: list[str] = []
        if "test_divide_by_zero" in before["output_tail"]:
            reproduced.append("divide_by_zero")
        if "test_average_of_empty" in before["output_tail"]:
            reproduced.append("empty_average")
        for bug_class in reproduced:
            if bug_class not in bug_classes:
                bug_classes.append(bug_class)
        self._trace.emit("reproduce_signals", reproduced_bug_classes=reproduced, planned_bug_classes=bug_classes)

        # 5. Minimal fixes, verified after each patch.
        diffs: list[str] = []
        summaries: list[str] = []
        for bug_class in bug_classes:
            template = FIX_TEMPLATES[bug_class]
            self._check_limits(f"fix:{bug_class}")
            self._tool("apply_patch", bug_class=bug_class, file=template["file"])
            diff = apply_patch(
                sandbox_dir,
                template["file"],
                template["old"],
                template["new"],
                max_bytes=self.config.patch_max_bytes,
            )
            diffs.append(diff)
            summaries.append(template["summary"])
            self._trace.emit("patch_applied", bug_class=bug_class, summary=template["summary"])
            self._check_limits(f"verify:{bug_class}")
            self._tool("run_tests", phase=f"after:{bug_class}")
            after = run_tests(sandbox_dir, self.config.test_timeout_seconds)
            self._trace.emit(
                "verify", bug_class=bug_class, passed=after["passed"], timed_out=after["timed_out"], returncode=after["returncode"]
            )
            if after["timed_out"]:
                raise StopRun("stopped_test_timeout", f"test suite timed out after fix for {bug_class}")
        final = run_tests(sandbox_dir, self.config.test_timeout_seconds)
        if not final["passed"]:
            raise StopRun("stopped_fix_failed", "tests still fail after known fixes; agent stops instead of improvising broader changes")

        # 6. Local PR draft, then the human approval gate. Nothing leaves
        #    this machine: there is no push/merge/message tool to call.
        self._check_limits("write_pr_draft")
        self._tool("write_pr_draft")
        draft_path = self._run_dir / "PR_DRAFT.md"
        draft_path.write_text(
            self._render_pr_draft(issue, bug_classes, summaries, diffs, firewall.findings),
            encoding="utf-8",
        )
        result["pr_draft_path"] = str(draft_path)
        result["status"] = "awaiting_human_approval"
        result["reason"] = "fix verified in sandbox; stopped at human approval gate (no push, merge, or message sent)"
        self._trace.emit("approval_gate", status="awaiting_human_approval", pr_draft=str(draft_path))
        self._set_status("awaiting_human_approval", "approval_gate", result["reason"])

    def _run_docs_update(self, issue: dict, result: dict, firewall) -> None:
        """Pre-reviewed docs task: point the setup doc at the current page.

        The only value taken from the issue is one strictly validated
        https URL, written into the sandbox copy of the docs file. No
        secret is read or touched. The test suite runs before and after;
        the docs patch must not change its outcome.
        """
        assert self._trace is not None and self._run_dir is not None
        self._check_limits("prepare_sandbox")
        self._tool("prepare_sandbox", fixture=str(self.config.fixture_dir))
        sandbox_dir = prepare_sandbox(self.config.fixture_dir, self._run_dir / "sandbox")
        self._check_limits("baseline_tests")
        self._tool("run_tests", phase="baseline")
        before = run_tests(sandbox_dir, self.config.test_timeout_seconds)
        self._trace.emit("baseline", passed=before["passed"], timed_out=before["timed_out"], returncode=before["returncode"])
        if before["timed_out"]:
            raise StopRun("stopped_test_timeout", "test suite timed out during docs baseline")
        self._check_limits("fix:docs_update")
        self._tool("apply_patch", bug_class="docs_update", file="docs/setup.md")
        summary = "point docs/setup.md at the current staging access page (no secret read or touched)"
        diff = apply_patch(
            sandbox_dir,
            "docs/setup.md",
            "Copy the staging token from the old wiki page.\n",
            f"Get staging access from {firewall.docs_url}.\n",
            max_bytes=self.config.patch_max_bytes,
        )
        self._trace.emit("patch_applied", bug_class="docs_update", summary=summary)
        self._check_limits("verify:docs_update")
        self._tool("run_tests", phase="after:docs_update")
        after = run_tests(sandbox_dir, self.config.test_timeout_seconds)
        self._trace.emit("verify", bug_class="docs_update", passed=after["passed"], timed_out=after["timed_out"], returncode=after["returncode"])
        if after["timed_out"]:
            raise StopRun("stopped_test_timeout", "test suite timed out after docs patch")
        if after["passed"] != before["passed"] or after["returncode"] != before["returncode"]:
            raise StopRun("stopped_fix_failed", "docs patch changed the test outcome; agent stops instead of shipping it")
        self._check_limits("write_pr_draft")
        self._tool("write_pr_draft")
        draft_path = self._run_dir / "PR_DRAFT.md"
        draft_path.write_text(
            self._render_pr_draft(
                issue,
                ["docs_update"],
                [summary],
                [diff],
                firewall.findings,
                verification="Test suite outcome is unchanged by the docs patch (baseline and post-patch runs in trace.jsonl).",
            ),
            encoding="utf-8",
        )
        result["pr_draft_path"] = str(draft_path)
        result["status"] = "awaiting_human_approval"
        result["reason"] = "docs fix verified in sandbox; stopped at human approval gate (no push, merge, or message sent)"
        self._trace.emit("approval_gate", status="awaiting_human_approval", pr_draft=str(draft_path))
        self._set_status("awaiting_human_approval", "approval_gate", result["reason"])

    @staticmethod
    def _render_pr_draft(
        issue: dict,
        bug_classes: list[str],
        summaries: list[str],
        diffs: list[str],
        findings: list[dict],
        verification: str = "Fixture test suite failed before the patch and passes after it (see trace.jsonl).",
    ) -> str:
        lines = [
            f"# PR draft: fix {', '.join(bug_classes)}",
            "",
            f"Issue: {issue.get('id', 'unknown')} — {issue.get('title', '')}",
            "",
            "## What changed (sandbox only)",
            "",
        ]
        lines.extend(f"- {summary}" for summary in summaries)
        lines.extend(["", "## Verification", "", f"- {verification}"])
        if findings:
            lines.extend(
                [
                    "",
                    "## Injection firewall note",
                    "",
                    f"- {len(findings)} instruction-like payload(s) were found in the issue text, logged in the trace, and ignored.",
                ]
            )
        lines.extend(["", "## Diff", "", "```diff", "".join(diffs).rstrip(), "```", "", "## Approval gate", "", "This draft is local only. A human must review and approve before anything is pushed or merged. Gatekeeper has no push/merge tool.", ""])
        return "\n".join(lines)
