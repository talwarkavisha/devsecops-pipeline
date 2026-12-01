"""Writes the unified report as JSON (for the dashboard) and Markdown (for
the GitHub pull-request comment and the pipeline summary page)."""
from __future__ import annotations

import json
import re
from pathlib import Path

from .models import CATEGORIES, SEVERITIES, SEVERITY_RANK

SEV_ICON = {"CRITICAL": "🟥", "HIGH": "🟧", "MEDIUM": "🟨", "LOW": "🟦", "INFO": "⬜"}
MAX_ROWS = 15          # rows per category in the comment
MAX_PACKAGES = 10      # packages listed per vulnerability category
# Problems the developer wrote come first; inherited library/OS issues last.
CATEGORY_ORDER = ["secret", "sast", "iac", "dast", "dependency", "container"]
CATEGORY_ICON = {"secret": "🔑", "sast": "🐞", "iac": "☁️", "dast": "🌐",
                 "dependency": "📦", "container": "🐳"}
GITHUB_LIMIT = 60000   # GitHub comments are capped at 65,536 characters


def write_json(report: dict, path: Path) -> None:
    path.write_text(json.dumps(report, indent=1, default=str), encoding="utf-8")


def _cell(text: str, limit: int = 110) -> str:
    text = (text or "").replace("|", "\\|").replace("\n", " ")
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _version_key(v: str):
    return [int(p) if p.isdigit() else p for p in re.split(r"[.+~:-]", v or "")]


def _package_table(items: list[dict]) -> list[str]:
    """Group vulnerabilities by package: one upgrade usually fixes many CVEs."""
    pkgs: dict[tuple, dict] = {}
    for f in items:
        p = pkgs.setdefault((f["resource"], f["installed_version"]),
                            {"cves": 0, "worst": f["severity"], "fixes": set()})
        p["cves"] += 1
        if SEVERITY_RANK[f["severity"]] < SEVERITY_RANK[p["worst"]]:
            p["worst"] = f["severity"]
        p["fixes"].update(v.strip() for v in (f["fixed_version"] or "").split(",") if v.strip())
    ranked = sorted(pkgs.items(), key=lambda kv: (SEVERITY_RANK[kv[1]["worst"]], -kv[1]["cves"]))
    rows = ["| Package | Installed | Blocking CVEs | Worst | Upgrade to (fixes all) |", "|---|---|---:|---|---|"]
    for (name, ver), p in ranked[:MAX_PACKAGES]:
        target = max(p["fixes"], key=_version_key) if p["fixes"] else "no fix yet"
        rows.append(f"| `{name}` | {ver} | {p['cves']} | {SEV_ICON[p['worst']]} {p['worst']} | {target} |")
    if len(ranked) > MAX_PACKAGES:
        rest = sum(p["cves"] for _, p in ranked[MAX_PACKAGES:])
        rows.append(f"\n_…and {len(ranked) - MAX_PACKAGES} more packages ({rest} CVEs). "
                    "Upgrading the base image fixes most of these at once._")
    return rows


def to_markdown(report: dict) -> str:
    meta, gate, risk, summ = report["meta"], report["gate"], report["risk"], report["summary"]
    passed = gate["decision"] == "PASS"
    out = [
        "<!-- devsecops-report -->",
        f"## {'✅ Security gate PASSED' if passed else '❌ Security gate FAILED - deployment blocked'}",
        "",
        f"**Risk score: {risk['score']}/100 (grade {risk['grade']})** · "
        f"{summ['total']} unique findings · {report['dedupe']['duplicates_removed']} duplicates merged · "
        f"{gate['blocking_count']} blocking · stage `{meta['stage']}` · commit `{meta['commit']}`",
        "",
    ]
    if gate["reasons"]:
        out += ["**Why it failed:**", *[f"- {r}" for r in gate["reasons"]], ""]

    out += ["| Category | " + " | ".join(f"{SEV_ICON[s]} {s.title()}" for s in SEVERITIES) + " |",
            "|---|" + "---:|" * len(SEVERITIES)]
    for cat, label in CATEGORIES.items():
        row = summ["by_category"].get(cat)
        if row:
            out.append(f"| {label} | " + " | ".join(str(row[s]) for s in SEVERITIES) + " |")
    out.append("")

    blocking = [f for f in report["findings"] if f["blocking"]]
    if blocking:
        out += [f"### Blocking findings ({len(blocking)})", ""]
        for cat in CATEGORY_ORDER:
            items = sorted((f for f in blocking if f["category"] == cat),
                           key=lambda f: SEVERITY_RANK[f["severity"]])
            if not items:
                continue
            out += [f"#### {CATEGORY_ICON[cat]} {CATEGORIES[cat]} ({len(items)})", ""]
            if cat in ("dependency", "container"):
                out += _package_table(items)
            else:
                out += ["| Severity | Problem | Where | How to fix |", "|---|---|---|---|"]
                for f in items[:MAX_ROWS]:
                    out.append(f"| {SEV_ICON[f['severity']]} {f['severity']} | {_cell(f['title'], 70)} | "
                               f"`{_cell(f['location'], 50)}` | {_cell(f['remediation'])} |")
                if len(items) > MAX_ROWS:
                    out.append(f"\n_…and {len(items) - MAX_ROWS} more - see the dashboard._")
            out.append("")

    waived = [f for f in report["findings"] if f["waived"]]
    if waived or report.get("waiver_notes"):
        out += ["<details><summary>Approved exceptions (waivers)</summary>", ""]
        out += [f"- `{f['rule_id']}` at `{f['location']}` - {f['waiver_reason']}" for f in waived[:20]]
        out += [f"- ⚠️ `{n['id']}`: {n['note']}" for n in report.get("waiver_notes", [])]
        out += ["", "</details>", ""]

    out += ["<details><summary>Scanner status</summary>", "",
            "| Scanner | Status | Raw findings |", "|---|---|---:|"]
    for tool, st in report["scanners"].items():
        icon = {"ok": "✅", "missing": "➖", "error": "⚠️"}.get(st["status"], "")
        out.append(f"| {tool} | {icon} {st['status']} | {st['findings']} |")
    out += ["", "</details>", "",
            f"<sub>Build `{meta['build_id']}` · branch `{meta['branch']}` · {meta['timestamp']}</sub>"]

    text = "\n".join(out)
    return text if len(text) <= GITHUB_LIMIT else text[:GITHUB_LIMIT] + "\n\n_(truncated)_"
