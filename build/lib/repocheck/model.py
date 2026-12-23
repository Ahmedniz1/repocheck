from __future__ import annotations

from dataclasses import dataclass, field

BLOCK, REVIEW, SIGNAL = "block", "review", "signal"
RANK = {BLOCK: 3, REVIEW: 2, SIGNAL: 1}


@dataclass
class Finding:
    rule: str          # stable rule id, e.g. "JS-LOADER"
    severity: str      # block | review | signal
    path: str
    line: int
    title: str         # one plain-language sentence
    evidence: str = ""
    category: str = ""  # used to combine weak signals
    notes: list[str] = field(default_factory=list)

    def key(self):
        return (self.rule, self.path, self.line)


def downgrade(sev: str) -> str:
    return {BLOCK: REVIEW, REVIEW: SIGNAL, SIGNAL: SIGNAL}[sev]


def snippet(line: str, start: int = 0, width: int = 160) -> str:
    """Return a short, single-line, printable excerpt around `start`."""
    s = max(0, start - 40)
    text = line[s:s + width]
    text = "".join(ch if (ch.isprintable() and ord(ch) < 0x2000) or ch == " " else f"\\u{ord(ch):04x}" for ch in text)
    text = " ".join(text.split())
    prefix = "..." if s > 0 else ""
    suffix = "..." if s + width < len(line) else ""
    return prefix + text + suffix
