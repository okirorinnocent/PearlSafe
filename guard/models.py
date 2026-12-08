"""Data structures shared by every module."""
from __future__ import annotations

from dataclasses import dataclass, field, asdict

SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Info"]


@dataclass
class Finding:
    id: str
    category: str
    title: str
    severity: str
    explanation: str          # plain English: what is wrong
    impact: str               # plain English: why a business owner should care
    fix_steps: list           # numbered steps a non-technical owner can hand to their IT person
    effort: str = "Varies"
    confidence: str = "Confirmed"   # Confirmed / Probable / Needs manual check
    evidence: str = ""        # technical detail for the IT person
    subject: str = ""         # what the finding is about (port number, file path...) - used to compare scans

    @property
    def key(self) -> str:
        return f"{self.id}|{self.subject}"


@dataclass
class ScanResult:
    domain: str
    client: str = ""
    started_at: str = ""
    finished_at: str = ""
    authorized: bool = False
    findings: list = field(default_factory=list)   # list[Finding]
    passed: list = field(default_factory=list)     # list[str] - things that look good
    checks: list = field(default_factory=list)     # [{"name","status","note"}]
    tech: dict = field(default_factory=dict)
    score: int = 100
    rating: str = "Low"

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "ScanResult":
        d = dict(d)
        d["findings"] = [Finding(**f) for f in d.get("findings", [])]
        return cls(**d)
