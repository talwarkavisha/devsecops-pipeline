"""
Command line entry point.

  python -m aggregator --reports-dir reports --policy policy/policy.yaml \
                       --out-dir reports --stage pre-deploy --db data/security.db

  python -m aggregator import reports/security-report.json --db data/security.db

Exit code: 0 = gate passed, 1 = gate failed (blocks the pipeline), 2 = setup error.
"""
from __future__ import annotations

import argparse
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

import yaml

from . import engine, report, store
from .parsers import load_reports


def build_report(reports_dir: Path, policy: dict, stage: str, meta: dict) -> dict:
    stages = policy.get("stages", {})
    if stage not in stages:
        raise SystemExit(f"Unknown stage '{stage}'. Defined in policy: {', '.join(stages)}")
    required = stages[stage]

    raw, scanner_status = load_reports(reports_dir, {"severity_overrides": policy.get("severity_overrides"),
                                                     "iac_fixes": policy.get("iac_fixes")})
    findings, duplicates = engine.deduplicate(raw)
    waiver_notes = engine.apply_waivers(findings, policy.get("waivers") or [])
    gate = engine.evaluate_gate(findings, scanner_status, policy.get("gate", {}), required)
    risk = engine.risk_score(findings, policy.get("risk", {}))

    order = {c: i for i, c in enumerate(["secret", "sast", "iac", "dast", "dependency", "container"])}
    findings.sort(key=lambda f: (not f.blocking, order.get(f.category, 9), engine.SEVERITY_RANK[f.severity]))
    return {
        "meta": {**meta, "stage": stage, "policy_version": policy.get("version", 1)},
        "gate": gate,
        "risk": risk,
        "summary": engine.summarise(findings),
        "dedupe": {"raw_findings": len(raw), "unique_findings": len(findings),
                   "duplicates_removed": duplicates},
        "scanners": {t: s for t, s in scanner_status.items() if t in required or s["status"] == "ok"},
        "waiver_notes": waiver_notes,
        "findings": [f.to_dict() for f in findings],
    }


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["import"]:
        p = argparse.ArgumentParser(prog="aggregator import")
        p.add_argument("files", nargs="+", type=Path)
        p.add_argument("--db", type=Path, default=Path("data/security.db"))
        a = p.parse_args(argv[1:])
        for f in a.files:
            print("imported", store.import_file(f, a.db))
        return 0

    p = argparse.ArgumentParser(prog="aggregator", description="Merge scanner reports and apply the security gate")
    p.add_argument("--reports-dir", type=Path, default=Path("reports"))
    p.add_argument("--policy", type=Path, default=Path("policy/policy.yaml"))
    p.add_argument("--out-dir", type=Path, default=Path("reports"))
    p.add_argument("--stage", default="pre-deploy")
    p.add_argument("--build-id", default=os.getenv("GITHUB_RUN_ID", "local"))
    p.add_argument("--commit", default=(os.getenv("GITHUB_SHA") or "unknown")[:7])
    p.add_argument("--branch", default=os.getenv("GITHUB_HEAD_REF") or os.getenv("GITHUB_REF_NAME") or "unknown")
    p.add_argument("--db", type=Path, help="also save into this SQLite database")
    a = p.parse_args(argv)

    try:
        policy = yaml.safe_load(a.policy.read_text(encoding="utf-8")) or {}
        fixes_file = a.policy.parent / "iac-fixes.yaml"
        if fixes_file.exists():
            policy["iac_fixes"] = yaml.safe_load(fixes_file.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError) as exc:
        print(f"Cannot read policy {a.policy}: {exc}", file=sys.stderr)
        return 2

    meta = {"build_id": a.build_id, "commit": a.commit, "branch": a.branch,
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    rep = build_report(a.reports_dir, policy, a.stage, meta)

    a.out_dir.mkdir(parents=True, exist_ok=True)
    report.write_json(rep, a.out_dir / "security-report.json")
    md = report.to_markdown(rep)
    (a.out_dir / "security-report.md").write_text(md, encoding="utf-8")
    if os.getenv("GITHUB_STEP_SUMMARY"):  # shows the report on the GitHub Actions run page
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as fh:
            fh.write(md + "\n")
    if a.db:
        store.save(rep, a.db)

    g, r = rep["gate"], rep["risk"]
    print(f"\nSecurity gate: {g['decision']}   risk {r['score']}/100 (grade {r['grade']})   "
          f"{rep['summary']['total']} findings, {g['blocking_count']} blocking, "
          f"{rep['dedupe']['duplicates_removed']} duplicates merged")
    for reason in g["reasons"]:
        print(f"  - {reason}")
    return 0 if g["decision"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
