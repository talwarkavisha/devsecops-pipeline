"""The one common format that every scanner's output is converted into."""
from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field

SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}  # CRITICAL=0 (worst)

# What kind of problem a finding is. Each scanner produces one or two of these.
CATEGORIES = {
    "secret": "Hard-coded secret",
    "sast": "Insecure code",
    "dependency": "Vulnerable library",
    "container": "Vulnerable OS package in image",
    "iac": "Cloud / container misconfiguration",
    "dast": "Runtime web vulnerability",
}


@dataclass
class Finding:
    tool: str                      # scanner that reported it, e.g. "semgrep"
    category: str                  # one of CATEGORIES
    rule_id: str                   # scanner's rule / CVE id
    title: str
    severity: str                  # one of SEVERITIES (normalised)
    file: str = ""                 # file path, if any
    line: int | None = None
    resource: str = ""             # package, cloud resource or URL
    description: str = ""
    remediation: str = ""
    references: list[str] = field(default_factory=list)
    cwe: str = ""
    installed_version: str = ""
    fixed_version: str = ""
    fix_available: bool | None = None   # only meaningful for library/OS vulnerabilities
    instances: int = 1                  # e.g. ZAP alerts can hit many URLs
    # filled in by later stages of the pipeline
    tools: list[str] = field(default_factory=list)  # all tools that reported it (after dedupe)
    blocking: bool = False
    waived: bool = False
    waiver_reason: str = ""

    def __post_init__(self):
        self.severity = self.severity.upper() if self.severity else "INFO"
        if self.severity not in SEVERITY_RANK:
            self.severity = "LOW"
        if not self.tools:
            self.tools = [self.tool]

    @property
    def location(self) -> str:
        if self.file and self.line:
            return f"{self.file}:{self.line}"
        return self.file or self.resource

    def dedupe_key(self) -> tuple:
        """Two findings with the same key describe the same real problem."""
        if self.category in ("dependency", "container"):
            # the same CVE in the same package is reported by both the
            # dependency scan and the image scan
            return ("vuln", self.rule_id, self.resource.lower(), self.installed_version)
        if self.category == "secret":
            return ("secret", self.file, self.line)
        if self.category == "sast" and self.cwe:
            # different rule sets (ours + Semgrep's) flagging the same weakness on the same line
            return ("sast", self.cwe.split(":")[0], self.file, self.line)
        if self.category == "dast":
            return ("dast", self.rule_id, self.resource)
        return (self.category, self.rule_id, self.resource, self.file, self.line)

    @property
    def fingerprint(self) -> str:
        """Stable id, so the same finding can be tracked across builds."""
        raw = "|".join(str(p) for p in self.dedupe_key())
        return hashlib.sha1(raw.encode()).hexdigest()[:12]

    def to_dict(self) -> dict:
        d = asdict(self)
        d["fingerprint"] = self.fingerprint
        d["location"] = self.location
        return d
