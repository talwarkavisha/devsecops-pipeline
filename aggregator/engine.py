"""
The core of the project: de-duplication, waivers (approved exceptions),
the security gate decision and the risk score.
"""
from __future__ import annotations

import math
from collections import Counter
from datetime import date

from .models import SEVERITIES, SEVERITY_RANK, Finding


# ---------------------------------------------------------------- de-dupe --
def deduplicate(findings: list[Finding]) -> tuple[list[Finding], int]:
    """Merge findings that describe the same problem. Keeps the most severe
    copy and records every tool that reported it."""
    merged: dict[tuple, Finding] = {}
    for f in findings:
        key = f.dedupe_key()
        if key not in merged:
            merged[key] = f
            continue
        kept = merged[key]
        tools = sorted(set(kept.tools) | set(f.tools))
        if SEVERITY_RANK[f.severity] < SEVERITY_RANK[kept.severity]:
            f.tools = tools
            merged[key] = f
        else:
            kept.tools = tools
    unique = list(merged.values())
    return unique, len(findings) - len(unique)


# ---------------------------------------------------------------- waivers --
def apply_waivers(findings: list[Finding], waivers: list[dict], today: date | None = None) -> list[dict]:
    """Mark findings covered by an approved, unexpired exception.
    Returns notes about expired waivers so they show up in the report."""
    today = today or date.today()
    notes = []
    for w in waivers or []:
        expires = w.get("expires")
        if isinstance(expires, str):
            expires = date.fromisoformat(expires)
        if expires and expires < today:
            notes.append({"id": w.get("id"), "note": f"waiver expired on {expires} - finding is enforced again"})
            continue
        matched = 0
        for f in findings:
            if w.get("id") in (f.rule_id, f.fingerprint) and (
                    not w.get("path") or w["path"] in (f.file or f.resource)):
                f.waived = True
                f.waiver_reason = f"{w.get('reason', 'no reason given')} (approved by {w.get('approved_by', '?')}, until {expires})"
                matched += 1
        if not matched:
            notes.append({"id": w.get("id"), "note": "waiver matches no current finding - consider removing it"})
    return notes


# ------------------------------------------------------------------- gate --
def evaluate_gate(findings: list[Finding], scanner_status: dict, gate_cfg: dict, required: list[str]) -> dict:
    """Decide PASS or FAIL. Sets finding.blocking and returns the reasons."""
    block_sevs = set(gate_cfg.get("block_severities", ["CRITICAL", "HIGH"]))
    always_block = set(gate_cfg.get("always_block_categories", ["secret"]))
    only_fixable = gate_cfg.get("only_block_vulnerabilities_with_fix", True)
    reasons: list[str] = []

    # 1. fail closed: a scanner that crashed or did not run is a failure,
    #    otherwise a broken scanner would silently let everything through
    if gate_cfg.get("fail_if_scanner_missing", True):
        for tool in required:
            st = scanner_status.get(tool, {}).get("status", "missing")
            if st != "ok":
                reasons.append(f"Scanner '{tool}' did not produce a usable report ({st})")

    # 2. mark blocking findings
    for f in findings:
        if f.waived:
            continue
        if f.category in always_block:
            f.blocking = True
        elif f.severity in block_sevs:
            if f.category in ("dependency", "container") and only_fixable and not f.fix_available:
                continue  # nothing the developer can do yet - reported, not blocking
            f.blocking = True

    blocking = [f for f in findings if f.blocking]
    if blocking:
        by_cat = Counter(f.category for f in blocking)
        detail = ", ".join(f"{n} {c}" for c, n in by_cat.most_common())
        reasons.append(f"{len(blocking)} blocking finding(s): {detail}")

    # 3. optional caps on lower-severity findings
    for sev, limit in (gate_cfg.get("max_findings") or {}).items():
        count = sum(1 for f in findings if f.severity == sev and not f.waived)
        if count > limit:
            reasons.append(f"{count} {sev} findings exceed the limit of {limit}")

    return {"decision": "FAIL" if reasons else "PASS", "reasons": reasons,
            "blocking_count": len(blocking)}


# ------------------------------------------------------------- risk score --
def risk_score(findings: list[Finding], risk_cfg: dict) -> dict:
    """0 = no known risk, 100 = extreme. Each finding adds weight by severity;
    vulnerabilities with no fix yet and waived findings count less. The total
    is squashed onto 0-100 so one huge image cannot make the number meaningless."""
    weights = {**{"CRITICAL": 10, "HIGH": 5, "MEDIUM": 2, "LOW": 0.5, "INFO": 0},
               **(risk_cfg.get("weights") or {})}
    unfixable = risk_cfg.get("unfixable_multiplier", 0.3)
    waived = risk_cfg.get("waived_multiplier", 0.2)
    scale = risk_cfg.get("scale", 150)

    total = 0.0
    for f in findings:
        w = weights.get(f.severity, 0)
        if f.fix_available is False:
            w *= unfixable
        if f.waived:
            w *= waived
        total += w
    score = round(100 * (1 - math.exp(-total / scale)))
    grade = next(g for limit, g in [(10, "A"), (30, "B"), (50, "C"), (75, "D"), (101, "F")] if score < limit)
    return {"score": score, "grade": grade, "raw_weight": round(total, 1)}


def summarise(findings: list[Finding]) -> dict:
    by_sev = Counter(f.severity for f in findings)
    by_cat: dict[str, dict] = {}
    for f in findings:
        row = by_cat.setdefault(f.category, {s: 0 for s in SEVERITIES})
        row[f.severity] += 1
    by_tool = Counter(t for f in findings for t in f.tools)
    return {
        "total": len(findings),
        "by_severity": {s: by_sev.get(s, 0) for s in SEVERITIES},
        "by_category": by_cat,
        "by_tool": dict(by_tool),
        "waived": sum(1 for f in findings if f.waived),
        "fixable_vulnerabilities": sum(1 for f in findings if f.fix_available),
    }
