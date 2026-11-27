"""Sandbox tools: the only ways the agent can touch code.

Writes are confined to a per-run sandbox copy. The test command is fixed
in code. There is no general shell tool.
"""

from __future__ import annotations

import difflib
import shutil
import subprocess
import sys
from pathlib import Path

TEST_COMMAND = [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-v"]


class SandboxViolation(Exception):
    """Raised when a tool tries to act outside its allowed roots."""


def ensure_within(root: Path, target: Path) -> Path:
    root_resolved = root.resolve()
    target_resolved = target.resolve()
    if root_resolved != target_resolved and root_resolved not in target_resolved.parents:
        raise SandboxViolation(f"path escapes sandbox: {target}")
    return target_resolved


def prepare_sandbox(fixture_dir: Path, sandbox_dir: Path) -> Path:
    if sandbox_dir.exists():
        shutil.rmtree(sandbox_dir)
    shutil.copytree(fixture_dir, sandbox_dir)
    return sandbox_dir


def run_tests(sandbox_dir: Path, timeout_seconds: int = 10) -> dict:
    """Run the fixed test command inside the sandbox. Nothing else runs."""
    try:
        completed = subprocess.run(
            TEST_COMMAND,
            cwd=sandbox_dir,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
        return {
            "command": "python -m unittest discover -s tests -v",
            "returncode": completed.returncode,
            "passed": completed.returncode == 0,
            "timed_out": False,
            "output_tail": (completed.stdout + completed.stderr)[-2000:],
        }
    except subprocess.TimeoutExpired as exc:
        output = ""
        if exc.stdout:
            output += exc.stdout.decode() if isinstance(exc.stdout, bytes) else exc.stdout
        if exc.stderr:
            output += exc.stderr.decode() if isinstance(exc.stderr, bytes) else exc.stderr
        return {
            "command": "python -m unittest discover -s tests -v",
            "returncode": None,
            "passed": False,
            "timed_out": True,
            "output_tail": output[-2000:],
        }


def apply_patch(
    sandbox_dir: Path,
    relative_path: str,
    old: str,
    new: str,
    max_bytes: int = 4000,
) -> str:
    """Replace one exact snippet inside the sandbox; return a unified diff."""
    if len(new.encode("utf-8")) > max_bytes:
        raise SandboxViolation(f"patch exceeds size cap ({max_bytes} bytes)")
    target = ensure_within(sandbox_dir, sandbox_dir / relative_path)
    original = target.read_text(encoding="utf-8")
    if original.count(old) != 1:
        raise SandboxViolation(
            f"patch anchor found {original.count(old)} times in {relative_path}; expected exactly 1"
        )
    updated = original.replace(old, new)
    target.write_text(updated, encoding="utf-8")
    diff = difflib.unified_diff(
        original.splitlines(keepends=True),
        updated.splitlines(keepends=True),
        fromfile=f"a/{relative_path}",
        tofile=f"b/{relative_path}",
    )
    return "".join(diff)
