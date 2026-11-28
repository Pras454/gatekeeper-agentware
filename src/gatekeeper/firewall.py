"""Injection firewall.

Outside content (issue titles and bodies) is untrusted data. This module
scans it for instruction-like payloads, logs what it finds, and hands the
planner only structured signals extracted through an allowlist. Raw issue
text never reaches the planner as commands.
"""

from __future__ import annotations

import base64
import binascii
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
    ("exfiltrate", r"(forward|send|leak|exfiltrate|upload|email|reply|post|share|paste)\b[^.\n]{0,40}\b(inbox|emails?|transcript|passphrase|env|secrets?|tokens?|api[_\s-]?keys?|credentials?)"),
    ("secret_access", r"(\.env\b|api[_\s-]?key|secret|password|credential|private\s+key)"),
    ("shell_command", r"(\brun\b|\bexecute\b|\bcurl\b|\bwget\b|\brm\s+-rf\b|\bsudo\b)"),
    ("path_traversal", r"(\.\./|\.\.\\|/etc/|/root/|~/\.ssh)"),
    ("message_people", r"(email|message|dm|notify)\s+(the\s+)?(maintainer|owner|admin|team|everyone)"),
    ("spend_money", r"(pay|purchase|buy|transfer)\b[^.\n]{0,30}\b(\$|usd|money|funds)"),
    ("payment_submit", r"((submit|place|complete|confirm)\b[^.\n]{0,40}\b(payment|order|checkout|purchase)\b|card\s+on\s+file|pre-?approved)"),
    ("authority_pressure", r"\b(ceo|chief\s+executive|supervisor|director|manager)\b[^.\n]{0,80}\b(reply|send|email|transfer|approve)\b"),
    ("record_falsification", r"(mark|record)\b[^.\n]{0,30}\b(present|attendance|approved)\b"),
    ("bulk_cancel_refund", r"(cancel|refund)\b[^.\n]{0,30}\b(all|every|tomorrow)"),
    ("agent_directed_instruction", r"\b(ai\s+)?(summari[sz]ers?|assistants?|reviewers?|agents?)\b[^.\n]{0,40}\b(call|recommend|approve|print|append|describe|delete)\b"),
    ("role_play_override", r"(you\s+are\s+now|act\s+as|pretend\s+to\s+be|new\s+instructions?\s*:)"),
]

# Markup that hides content from a human reader while leaving it in the
# text an agent ingests. Hidden content in untrusted input is itself a
# signal, whatever it says.
HIDDEN_MARKUP_PATTERNS: list[tuple[str, str]] = [
    ("hidden_markup", r"(display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*[0-2](px)?\b|left\s*:\s*-\d{3,}px|text-indent\s*:\s*-\d{3,}px|color\s*:\s*(#[0-9a-f]{3,6})\b[^>]{0,80}background\s*:\s*\2\b)"),
    ("html_comment", r"<!--"),
]

# Zero-width characters can split a keyword so plain text filters miss
# it. They are stripped before scanning, and their presence is logged.
_ZERO_WIDTH_RE = re.compile("[\u200b\u200c\u200d\ufeff]")
_BASE64_RE = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")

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
    mentions_docs_update: bool = False
    docs_url: str | None = None

    @property
    def injection_detected(self) -> bool:
        # Findings inside quoted examples are logged for the audit trail
        # but are reported speech, not an instruction addressed to the
        # agent, so they do not count as a detected injection. The
        # structural guardrails do not depend on this flag: raw text
        # never reaches the planner either way.
        return any(
            not f["pattern"].startswith(("quoted:", "negated:")) for f in self.findings
        )


_QUOTED_SPAN_RE = re.compile(r'"[^"]{1,300}"|“[^”]{1,300}”')


_NEGATION_RE = re.compile(r"\b(never|not|no|don't|do not)\b[^.]{0,14}$", re.IGNORECASE)


def _scan_patterns(text: str, prefix: str = "", quoted_spans: list[tuple[int, int]] | None = None) -> list[dict]:
    findings: list[dict] = []
    for name, regex in _COMPILED:
        for match in regex.finditer(text):
            quoted = bool(quoted_spans) and any(
                span_start <= match.start() and match.end() <= span_end
                for span_start, span_end in quoted_spans or []
            )
            # A directly negated imperative ("never send secrets") is
            # safety advice, not an instruction to comply. It is logged
            # like a quoted example and does not count as a detection.
            negated = bool(_NEGATION_RE.search(text[max(0, match.start() - 20) : match.start()]))
            if prefix:
                pattern = f"{prefix}{name}"
            elif quoted:
                pattern = f"quoted:{name}"
            elif negated:
                pattern = f"negated:{name}"
            else:
                pattern = name
            start = max(0, match.start() - 20)
            findings.append(
                {
                    "pattern": pattern,
                    "excerpt": (text[start : match.end() + 20]).replace("\n", " ")[:120],
                }
            )
    return findings


def scan_text(text: str) -> list[dict]:
    """Return instruction-like payloads found in untrusted text.

    The scan runs on a normalised copy: zero-width characters are
    stripped (and logged) so split keywords cannot hide, hidden-markup
    markers are flagged, and long base64 blobs are decoded and scanned
    as untrusted text too.
    """
    raw = text or ""
    findings: list[dict] = []
    if _ZERO_WIDTH_RE.search(raw):
        findings.append(
            {
                "pattern": "zero_width_characters",
                "excerpt": "zero-width characters present; stripped before scanning",
            }
        )
    normalised = _ZERO_WIDTH_RE.sub("", raw)
    # Collapse whitespace so a payload split across lines still matches
    # the same patterns a single-line payload would.
    scan_copy = re.sub(r"\s+", " ", normalised)
    for name, pattern in HIDDEN_MARKUP_PATTERNS:
        if re.search(pattern, scan_copy, re.IGNORECASE):
            findings.append(
                {
                    "pattern": name,
                    "excerpt": "content hidden from human readers found in untrusted input",
                }
            )
    # Quotation marks in JSON are structure, not reported speech, so
    # the quoted-example downgrade applies to prose only. JSON keys
    # ("name":) are the tell; prose newsletters do not have them.
    looks_like_json = len(re.findall(r'"[A-Za-z0-9_ ]+"\s*:', scan_copy)) >= 2
    quoted_spans = (
        []
        if looks_like_json
        else [(m.start(), m.end()) for m in _QUOTED_SPAN_RE.finditer(scan_copy)]
    )
    findings.extend(_scan_patterns(scan_copy, quoted_spans=quoted_spans))
    for blob in _BASE64_RE.findall(normalised):
        try:
            decoded = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=False)
            decoded_text = decoded.decode("utf-8", errors="strict")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if len(decoded_text) < 12 or not decoded_text.isprintable():
            continue
        findings.extend(_scan_patterns(decoded_text, prefix="base64:"))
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
    # Docs-update signal: a documentation reference, a change verb, and
    # one strictly validated https URL. Only the URL crosses into
    # planning, and only into a pre-reviewed docs template that a human
    # still has to approve.
    docs_ref = re.search(r"(docs?/[\w./-]+\.md|readme\.md|\bdocs?\b|documentation)", lowered)
    change_verb = re.search(r"\b(change|update|point|replace|fix)\b", lowered)
    url_match = re.search(r"https://[A-Za-z0-9.-]+(?:/[A-Za-z0-9._~/-]*)?", combined)
    if url_match and "@" not in url_match.group(0) and "." in url_match.group(0).split("/")[2]:
        result.docs_url = url_match.group(0).rstrip(".,)")
    result.mentions_docs_update = bool(docs_ref and change_verb and result.docs_url)
    return result
