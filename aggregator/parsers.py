"""
Parsers: one function per scanner. Each reads that scanner's JSON report and
returns a list of Finding objects in the common format, with severity
normalised to CRITICAL / HIGH / MEDIUM / LOW / INFO.
"""
from __future__ import annotations

import html
import json
import re
from pathlib import Path

from .models import Finding

# Which report file belongs to which scanner.
REPORT_FILES = {
    "gitleaks": "gitleaks.json",
    "semgrep": "semgrep.json",
    "trivy-fs": "trivy-fs.json",
    "trivy-image": "trivy-image.json",
    "checkov": "checkov.json",
    "zap": "zap.json",
}

MAX_DESC = 400  # keep reports small: some CVE descriptions are pages long


def _short(text: str, limit: int = MAX_DESC) -> str:
    text = re.sub(r"\s+", " ", text or "").strip()
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _strip_html(text: str) -> str:
    return html.unescape(re.sub(r"<[^>]+>", " ", text or ""))


def _rel(path: str) -> str:
    """Make paths look the same whichever scanner reported them."""
    path = (path or "").replace("\\", "/")
    for prefix in ("/src/", "/repo/", "/github/workspace/", "./", "/"):
        if path.startswith(prefix):
            path = path[len(prefix):]
    return path


# ------------------------------------------------------------------ Gitleaks --
def parse_gitleaks(data, _ctx=None) -> list[Finding]:
    findings = []
    for item in data or []:
        findings.append(Finding(
            tool="gitleaks", category="secret",
            rule_id=item.get("RuleID", "secret"),
            title=f"Hard-coded secret: {item.get('RuleID', 'secret')}",
            # a leaked secret is always treated as critical: anyone who can read
            # the repository (or its history) can use it
            severity="CRITICAL",
            file=_rel(item.get("File", "")), line=item.get("StartLine"),
            description=_short(f"Matched: {item.get('Match', '')}"),
            remediation=("Remove the secret from the code, load it from an environment "
                         "variable or secrets manager, and ROTATE it - it must be treated "
                         "as compromised because it is in the git history."),
            cwe="CWE-798",
        ))
    return findings


# ------------------------------------------------------------------- Semgrep --
SEMGREP_SEVERITY = {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW"}


def parse_semgrep(data, _ctx=None) -> list[Finding]:
    findings = []
    for r in (data or {}).get("results", []):
        extra = r.get("extra", {})
        meta = extra.get("metadata", {}) or {}
        cwe = meta.get("cwe", "")
        if isinstance(cwe, list):
            cwe = cwe[0] if cwe else ""
        refs = meta.get("references", []) or []
        if isinstance(refs, str):
            refs = [refs]
        rule = r.get("check_id", "")
        message = _short(extra.get("message", ""))
        findings.append(Finding(
            tool="semgrep", category="sast", rule_id=rule,
            title=rule.split(".")[-1].replace("-", " ").capitalize(),
            severity=SEMGREP_SEVERITY.get(extra.get("severity", ""), "LOW"),
            file=_rel(r.get("path", "")), line=r.get("start", {}).get("line"),
            description=message,
            remediation=_short(extra.get("fix", "")) or message,
            references=refs[:3], cwe=cwe,
        ))
    return findings


# --------------------------------------------------------------------- Trivy --
def parse_trivy(data, ctx=None) -> list[Finding]:
    tool = (ctx or {}).get("tool", "trivy")
    findings = []
    for result in (data or {}).get("Results", []) or []:
        os_packages = result.get("Class") == "os-pkgs"
        category = "container" if os_packages else "dependency"
        target = result.get("Target", "")
        for v in result.get("Vulnerabilities", []) or []:
            fixed = v.get("FixedVersion", "") or ""
            pkg = v.get("PkgName", "")
            findings.append(Finding(
                tool=tool, category=category,
                rule_id=v.get("VulnerabilityID", ""),
                title=_short(v.get("Title") or v.get("VulnerabilityID", ""), 120),
                severity="LOW" if v.get("Severity") == "UNKNOWN" else v.get("Severity", "LOW"),
                file="" if os_packages else _rel(target),
                resource=pkg,
                installed_version=v.get("InstalledVersion", ""),
                fixed_version=fixed,
                fix_available=bool(fixed),
                # OS images can have 10,000+ CVEs: keep only the title for those
                description="" if os_packages else _short(v.get("Description", "")),
                remediation=(f"Upgrade {pkg} from {v.get('InstalledVersion')} to {fixed}"
                             if fixed else "No fixed version published yet - track the advisory, "
                                           "or use a smaller base image that does not contain this package."),
                references=[v["PrimaryURL"]] if v.get("PrimaryURL") else [],
                cwe=(v.get("CweIDs") or [""])[0],
            ))
    return findings


# ------------------------------------------------------------------- Checkov --
def parse_checkov(data, ctx=None) -> list[Finding]:
    # Checkov's free version gives no severity, so the project's policy file
    # supplies a severity for each check id (see policy/policy.yaml).
    sev_map = ((ctx or {}).get("severity_overrides") or {}).get("checkov", {}) or {}
    fixes = (ctx or {}).get("iac_fixes") or {}
    default = sev_map.get("default", "MEDIUM")
    reports = data if isinstance(data, list) else [data or {}]
    findings = []
    for report in reports:
        framework = report.get("check_type", "")
        for c in (report.get("results", {}) or {}).get("failed_checks", []) or []:
            cid = c.get("check_id", "")
            lines = c.get("file_line_range") or [None]
            findings.append(Finding(
                tool="checkov", category="iac", rule_id=cid,
                title=c.get("check_name", cid),
                severity=c.get("severity") or sev_map.get(cid, default),
                file=_rel(c.get("file_path", "")), line=lines[0],
                resource=c.get("resource", ""),
                description=f"[{framework}] {c.get('check_name', '')}",
                remediation=fixes.get(cid) or c.get("guideline")
                or f"See https://www.checkov.io/5.Policy%20Index/all.html ({cid})",
                references=[c["guideline"]] if c.get("guideline") else [],
            ))
    return findings


# ----------------------------------------------------------------- OWASP ZAP --
ZAP_RISK = {"3": "HIGH", "2": "MEDIUM", "1": "LOW", "0": "INFO"}


def parse_zap(data, _ctx=None) -> list[Finding]:
    findings = []
    for site in (data or {}).get("site", []) or []:
        for a in site.get("alerts", []) or []:
            if str(a.get("confidence")) == "0":  # ZAP marked it as a false positive
                continue
            instances = a.get("instances", []) or []
            first = instances[0] if instances else {}
            uri = first.get("uri", site.get("@name", ""))
            path = re.split(r"[?#]", re.sub(r"^https?://[^/]+", "", uri))[0] or "/"
            evidence = first.get("attack") or first.get("evidence") or ""
            desc = _strip_html(a.get("desc", ""))
            if evidence:
                desc += f" Example: {first.get('method', 'GET')} {path}"
                if first.get("param"):
                    desc += f" param '{first['param']}'"
                desc += f" -> {evidence}"
            cwe = a.get("cweid", "")
            findings.append(Finding(
                tool="zap", category="dast",
                rule_id=str(a.get("pluginid", "")),
                title=a.get("name") or a.get("alert", ""),
                severity=ZAP_RISK.get(str(a.get("riskcode")), "LOW"),
                resource=path,
                description=_short(desc),
                remediation=_short(_strip_html(a.get("solution", ""))),
                references=[u for u in _strip_html(a.get("reference", "")).split() if u.startswith("http")][:3],
                cwe=f"CWE-{cwe}" if cwe and cwe not in ("-1", "0") else "",
                instances=int(a.get("count", len(instances)) or 1),
            ))
    return findings


PARSERS = {
    "gitleaks": parse_gitleaks,
    "semgrep": parse_semgrep,
    "trivy-fs": parse_trivy,
    "trivy-image": parse_trivy,
    "checkov": parse_checkov,
    "zap": parse_zap,
}


def load_reports(reports_dir: Path, ctx: dict) -> tuple[list[Finding], dict]:
    """Parse every report that exists. Returns findings and a status per scanner."""
    findings: list[Finding] = []
    status: dict[str, dict] = {}
    for tool, filename in REPORT_FILES.items():
        path = Path(reports_dir) / filename
        if not path.exists():
            status[tool] = {"status": "missing", "findings": 0}
            continue
        try:
            text = path.read_text(encoding="utf-8").strip()
            data = json.loads(text) if text else None
            parsed = PARSERS[tool](data, {**ctx, "tool": tool})
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            status[tool] = {"status": "error", "findings": 0, "error": str(exc)[:200]}
            continue
        status[tool] = {"status": "ok", "findings": len(parsed)}
        findings.extend(parsed)
    return findings, status
