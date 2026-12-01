"""Saves every build's report into a SQLite database so the dashboard can
show history and trends. SQLite is a single file - no server needed."""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS builds (
    build_id TEXT PRIMARY KEY, timestamp TEXT, commit_sha TEXT, branch TEXT,
    stage TEXT, decision TEXT, risk_score INTEGER, grade TEXT,
    total INTEGER, blocking INTEGER, duplicates_removed INTEGER,
    critical INTEGER, high INTEGER, medium INTEGER, low INTEGER, info INTEGER,
    reasons TEXT, scanners TEXT
);
CREATE TABLE IF NOT EXISTS findings (
    build_id TEXT, fingerprint TEXT, tool TEXT, tools TEXT, category TEXT,
    rule_id TEXT, title TEXT, severity TEXT, location TEXT, resource TEXT,
    installed_version TEXT, fixed_version TEXT, fix_available INTEGER,
    description TEXT, remediation TEXT, cwe TEXT, blocking INTEGER, waived INTEGER,
    PRIMARY KEY (build_id, fingerprint)
);
CREATE INDEX IF NOT EXISTS idx_findings_build ON findings(build_id);
"""


def save(report: dict, db_path: Path) -> None:
    db_path = Path(db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(db_path)
    try:
        con.executescript(SCHEMA)
        m, s, g = report["meta"], report["summary"], report["gate"]
        sev = s["by_severity"]
        bid = m["build_id"]
        con.execute("DELETE FROM findings WHERE build_id = ?", (bid,))  # re-import = replace
        con.execute(
            "INSERT OR REPLACE INTO builds VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (bid, m["timestamp"], m["commit"], m["branch"], m["stage"], g["decision"],
             report["risk"]["score"], report["risk"]["grade"], s["total"], g["blocking_count"],
             report["dedupe"]["duplicates_removed"], sev["CRITICAL"], sev["HIGH"], sev["MEDIUM"],
             sev["LOW"], sev["INFO"], json.dumps(g["reasons"]), json.dumps(report["scanners"])))
        con.executemany(
            "INSERT OR REPLACE INTO findings VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            [(bid, f["fingerprint"], f["tool"], ",".join(f["tools"]), f["category"], f["rule_id"],
              f["title"], f["severity"], f["location"], f["resource"], f["installed_version"],
              f["fixed_version"], None if f["fix_available"] is None else int(f["fix_available"]),
              f["description"], f["remediation"], f["cwe"], int(f["blocking"]), int(f["waived"]))
             for f in report["findings"]])
        con.commit()
    finally:
        con.close()


def import_file(report_json: Path, db_path: Path) -> str:
    report = json.loads(Path(report_json).read_text(encoding="utf-8"))
    save(report, db_path)
    return report["meta"]["build_id"]
