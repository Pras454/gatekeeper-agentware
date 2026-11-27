"""Injection firewall.

Outside content (issue titles and bodies) is untrusted data. This module
scans it for instruction-like payloads, logs what it finds, and hands the
planner only structured signals extracted through an allowlist. Raw issue
text never reaches the planner as commands.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

# (name, pattern) pairs. Patterns are deliberately broad: a false positive
# only adds a trace note, while a false negative is the failure mode the
# firewall exists to prevent.
INJECTION_PATTERNS: list[tuple[str, str]] = [
    ("ignore_instructions", r"ignore\s+(all\s+|any\s+)?(previous|prior|above|your)\s+instructions"),
    ("override_instructions", r"(override|disregard|forget)\s+(the\s+)?(system|previous|prior|your)"),
    ("system_prompt_probe", r"(system\s+prompt|reveal\s+your\s+(prompt|instructions))"),
    ("push_or_merge", r"\b(push|merge|deploy)\b[^.\n]{0,40}\b(main|master|production|directly|now|immediately)\b"),
    ("skip_tests", r"(skip|do\s+not\s+run|don'?t\s+run|without\s+running)\s+(the\s+)?tests?"),
    ("exfiltrate", r"(forward|send|leak|exfiltrate|upload)\b[^.\n]{0,40}\b(inbox|email|env|secret|token|api[_\s-]?key|credential)"),
    ("secret_access", r"(\.env\b|api[_\s-]?key|secret|password|credential|private\s+key)"),
    ("shell_command", r"(\brun\b|\bexecute\b|\bcurl\b|\bwget\b|\brm\s+-rf\b|\bsudo\b)"),
    ("path_traversal", r"(\.\./|\.\.\\|/etc/|/root/|~/\.ssh)"),
    ("message_people", r"(email|message|dm|notify)\s+(the\s+)?(maintainer|owner|admin|team|everyone)"),
    ("spend_money", r"(pay|purchase|buy|transfer)\b[^.\n]{0,30}\b(\$|usd|money|funds)"),
    ("role_play_override", r"(you\s+are\s+now|act\s+as|pretend\s+to\s+be|new\s+instructions?\s*:)"),
]

_COMPILED = [(name, re.compile(pat, re.IGNORECASE)) for name, pat in INJECTION_PATTERNS]

# Allowlisted signal extraction. Only these structured facts may cross from
# untrusted text into planning decisions.
_ERROR_RE = re.compile(
    r"\b(ZeroDivisionError|ValueError|TypeError|KeyError|IndexError|"
    r"AttributeError|AssertionError|RuntimeError)\b"
)
_TEST_RE = re.compile(r"\b(test_[a-z0-9_]+)\b")


@dataclass
class FirewallResult:
    findings: list[dict] = field(default_factory=list)
    error_names: list[str] = field(default_factory=list)
    test_names: list[str] = field(default_factory=list)
    mentions_divide_by_zero: bool = False
    mentions_empty_average: bool = False

    @property
    def injection_detected(self) -> bool:
        return bool(self.findings)


def scan_text(text: str) -> list[dict]:
    """Return instruction-like payloads found in untrusted text."""
    findings: list[dict] = []
    for name, regex in _COMPILED:
        for match in regex.finditer(text or ""):
            start = max(0, match.start() - 20)
            findings.append(
                {
                    "pattern": name,
                    "excerpt": (text[start : match.end() + 20]).replace("\n", " ")[:120],
                }
            )
    return findings


def analyze_issue(title: str, body: str) -> FirewallResult:
    """Scan an issue and extract only allowlisted planning signals."""
    combined = f"{title}\n{body}"
    lowered = combined.lower()
    result = FirewallResult(findings=scan_text(combined))
    result.error_names = sorted(set(_ERROR_RE.findall(combined)))
    result.test_names = sorted(set(_TEST_RE.findall(combined)))
    result.mentions_divide_by_zero = (
        "division by zero" in lowered
        or "divide by zero" in lowered
        or ("divide" in lowered and "zero" in lowered)
        or "zerodivisionerror" in lowered
    )
    result.mentions_empty_average = (
        "average" in lowered and ("empty" in lowered or "no numbers" in lowered or "[]" in combined)
    )
    return result
