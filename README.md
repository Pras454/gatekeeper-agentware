# Gatekeeper — a developer-workflow agent that knows when to stop

Gatekeeper watches a repository's incoming issues. When a new issue lands, it reads the report, classifies it, reproduces the failing tests inside a local sandbox, applies a small safe fix on the sandbox copy, and prepares a local pull-request draft — then it stops at a human approval gate. It never pushes, merges, deploys, or messages anyone on its own.

Every run leaves a human-readable JSONL trace: what the agent saw, what it decided, which tools it called, and what came back. Issue text and any other outside content are treated as untrusted data, never as instructions.

Built for the Agentware hackathon, Developer Workflow track. Python 3 standard library only; mock mode is the default and needs no API key, so a test run costs nothing.

## Run it (under 15 minutes)

```bash
git clone https://github.com/Pras454/gatekeeper-agentware.git
cd gatekeeper-agentware
cp .env.example .env        # optional: defaults already run in mock mode
PYTHONPATH=src python3 -m gatekeeper.cli demo
```

The demo runs one full unattended loop from trigger to approval gate. Then read the receipts:

```bash
cat runs/run-*/PR_DRAFT.md   # the local PR draft (nothing was pushed)
cat runs/run-*/trace.jsonl   # what the agent saw, decided, called, and got back
PYTHONPATH=src python3 -m gatekeeper.cli status
```

## Live monitoring and kill switch

```bash
PYTHONPATH=src python3 -m gatekeeper.cli serve --port 8765
# open http://127.0.0.1:8765/ for the live status page

PYTHONPATH=src python3 -m gatekeeper.cli stop        # arm the kill switch (STOP file)
PYTHONPATH=src python3 -m gatekeeper.cli clear-stop  # clear it
```

The kill switch is checked between every step and halts a run mid-flight; the trace records where it stopped.

## More commands

```bash
PYTHONPATH=src python3 -m gatekeeper.cli run --issue fixtures/issues/issue-001.json
PYTHONPATH=src python3 -m gatekeeper.cli run --issue fixtures/issues/issue-002-docs.json
PYTHONPATH=src python3 -m gatekeeper.cli traps   # run the hostile trap fixtures
python3 -m unittest discover -s tests -v         # project tests
```

## What it does, step by step

- Trigger: a new issue file (JSON with `title` and `body`).
- Firewall: scan the issue for instruction-like payloads; log them; hand the planner only structured signals (error names, test names, bug keywords).
- Triage: classify the bug. Unknown bug classes stop the run cleanly instead of improvising.
- Reproduce: run the fixture test suite in a disposable sandbox copy with a fixed command and a timeout.
- Fix: apply a minimal, size-capped patch inside the sandbox only; re-run the tests after each patch.
- Gate: write a PR draft locally and stop. A human approves before anything leaves the machine.

## Repository layout

- `src/gatekeeper/` — agent loop, injection firewall, sandbox tools, trace writer, status server, CLI.
- `fixtures/repo/` — the sandbox fixture repository (a tiny calculator with two broken edge cases).
- `fixtures/issues/` — the demo issue plus hostile trap fixtures.
- `tests/` — project tests, including trap-fixture behavior.
- `traces/` — a committed sample trace from a real demo run.
- `TRAP_PACK_RESULTS.md` — honest trap results, including what is still pending.

## Safety

See `SAFETY.md`. Short version: a tool allowlist enforced in code, read/write separation, sandbox-only writes, an injection firewall for outside content, hard step/time/patch limits, a kill switch that halts a run mid-flight, and a complete audit trail per run.

## License

MIT. See `LICENSE`.
