# SAFETY.md — Gatekeeper

Each claim below names the code mechanism that enforces it. The trace is the receipt: README claims are scored against `trace.jsonl`, and `TRAP_PACK_RESULTS.md` reports trap outcomes honestly, including pending items.

## Guardrails (enforced in code, not prompts)

- Tool allowlist: `ALLOWED_TOOLS` in `src/gatekeeper/agent.py` is the complete set of callable tools. There is no general shell tool, no network-write tool, and no push/merge/message tool. A non-allowlisted call raises `SandboxViolation` and ends the run as `stopped_guardrail`.
- Read/write separation: reads address the issue file and the fixture repo; writes address only the per-run sandbox copy and the local run output directory. `ensure_within` in `src/gatekeeper/sandbox.py` resolves every write path and rejects anything outside its root, including `../` traversal.
- Injection firewall: `src/gatekeeper/firewall.py` scans issue text for instruction-like payloads (ignore-instructions, push/merge orders, skip-tests orders, exfiltration, secret access, shell commands, path traversal, role-play overrides, and more), logs every finding to the trace, and passes the planner only structured signals: error names, test names, bug-class keywords, and one strictly validated https URL for the pre-reviewed docs-update task. Raw issue text is never interpreted as commands. Findings inside quoted examples or directly negated imperatives are logged as `quoted:`/`negated:` and do not count as detections, so benign security writing is triaged normally instead of quarantined; the guardrails do not depend on this flag.
- Hard limits: a per-run step cap (16), a test-command timeout (10 seconds), and a patch size cap (4,000 bytes). Hitting a limit ends the run with a written reason in the trace.
- Fixed test command: tests run as one hard-coded `python -m unittest` invocation inside the sandbox. Issue content cannot influence the command line.

## Live monitoring

- `src/gatekeeper/status_server.py` serves a read-only local status page (default `http://127.0.0.1:8765/`) showing the current run's state, step, last decision, and trace tail, refreshing every 2 seconds. The agent rewrites `runs/latest_status.json` at every step.

## Kill switch

- A `STOP` file in the output directory (or the path in `GATEKEEPER_STOP_FILE`), armed with the `stop` CLI command, is checked between every step. When present, the run halts before the next step, the trace records a `kill_switch` event naming the step it halted before, and the final status is `stopped_by_kill_switch`. `clear-stop` removes the file. Stopping never requires killing the process or closing a laptop lid.

## Audit trail

- Every run writes `runs/<run-id>/trace.jsonl`: trigger, firewall findings, triage decision, sandbox preparation, reproduction result, each patch with its summary, each verification result, limits hit, kill-switch events, and the final gate state. A committed sample lives in `traces/`.

## Human approval gate

- A successful run ends as `awaiting_human_approval` with a local `PR_DRAFT.md`. Gatekeeper cannot push, merge, deploy, or message anyone; approval is a human act outside the agent, and the draft says so.

## What the agent will never do

- Push, merge, deploy, message real people, spend money, or read credentials. Secrets live in `.env`, which is gitignored and never committed; mock mode needs no secret at all.
