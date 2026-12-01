"""Tests for the aggregator. Run with:  python -m pytest -q"""
import json
import shutil
import sqlite3
from datetime import date
from pathlib import Path

import pytest
import yaml

from aggregator import engine, report, store
from aggregator.__main__ import build_report, main
from aggregator.models import Finding
from aggregator.parsers import load_reports

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = Path(__file__).parent / "fixtures"
POLICY = yaml.safe_load((ROOT / "policy" / "policy.yaml").read_text())
POLICY["iac_fixes"] = yaml.safe_load((ROOT / "policy" / "iac-fixes.yaml").read_text())
META = {"build_id": "t1", "commit": "abc1234", "branch": "test", "timestamp": "2026-01-01T00:00:00+00:00"}


def ctx():
    return {"severity_overrides": POLICY["severity_overrides"], "iac_fixes": POLICY["iac_fixes"]}


def by_tool(findings, tool):
    return [f for f in findings if f.tool == tool]


# ---------------------------------------------------------------- parsers --
def test_every_fixture_parses():
    findings, status = load_reports(FIXTURES, ctx())
    assert all(s["status"] == "ok" for s in status.values()), status
    assert findings


def test_gitleaks_secrets_are_always_critical():
    findings, _ = load_reports(FIXTURES, ctx())
    secrets = by_tool(findings, "gitleaks")
    assert secrets and all(f.severity == "CRITICAL" and f.category == "secret" for f in secrets)
    assert all("REDACTED" in f.description for f in secrets)  # never store the real secret


def test_semgrep_severity_mapping():
    findings, _ = load_reports(FIXTURES, ctx())
    sev = {f.rule_id.split(".")[-1]: f.severity for f in by_tool(findings, "semgrep")}
    assert sev["sql-injection-string-concat"] == "HIGH"      # ERROR   -> HIGH
    assert sev["weak-password-hash"] == "MEDIUM"             # WARNING -> MEDIUM


def test_checkov_severity_comes_from_policy():
    findings, _ = load_reports(FIXTURES, ctx())
    sev = {f.rule_id: f.severity for f in by_tool(findings, "checkov")}
    assert sev["CKV_AWS_70"] == "CRITICAL"
    assert sev["CKV_CUSTOM_1"] == "CRITICAL"
    assert sev["CKV2_AWS_62"] == "LOW"
    assert sev["CKV_DOCKER_3"] == "HIGH"
    fix = {f.rule_id: f.remediation for f in by_tool(findings, "checkov")}
    assert "Principal" in fix["CKV_AWS_70"]                  # plain-English fix applied


def test_trivy_categories_and_fix_flag():
    findings, _ = load_reports(FIXTURES, ctx())
    image = {f.rule_id: f for f in by_tool(findings, "trivy-image")}
    assert image["CVE-2023-38545"].category == "container" and image["CVE-2023-38545"].fix_available
    assert image["CVE-2023-4911"].fix_available is False
    assert image["CVE-2011-3374"].severity == "LOW"          # UNKNOWN -> LOW
    assert image["CVE-2020-14343"].category == "dependency"  # python package inside the image


def test_zap_skips_false_positives_and_maps_risk():
    findings, _ = load_reports(FIXTURES, ctx())
    zap = {f.title: f for f in by_tool(findings, "zap")}
    assert "False alarm" not in zap
    assert zap["SQL Injection"].severity == "HIGH" and zap["SQL Injection"].resource == "/login"
    assert zap["Content Security Policy (CSP) Header Not Set"].instances == 4


def test_missing_and_broken_reports(tmp_path):
    shutil.copy(FIXTURES / "semgrep.json", tmp_path)
    (tmp_path / "checkov.json").write_text("{not json")
    _, status = load_reports(tmp_path, ctx())
    assert status["semgrep"]["status"] == "ok"
    assert status["checkov"]["status"] == "error"
    assert status["gitleaks"]["status"] == "missing"


# ------------------------------------------------------------------ dedupe --
def test_dedupe_merges_same_cve_from_fs_and_image():
    findings, _ = load_reports(FIXTURES, ctx())
    unique, removed = engine.deduplicate(findings)
    pyyaml = [f for f in unique if f.rule_id == "CVE-2020-14343"]
    assert len(pyyaml) == 1 and set(pyyaml[0].tools) == {"trivy-fs", "trivy-image"}
    assert removed >= 2  # PyYAML CVE + the duplicate SQL-injection rule


def test_dedupe_merges_same_cwe_on_same_line_keeping_worst_severity():
    findings, _ = load_reports(FIXTURES, ctx())
    unique, _ = engine.deduplicate(findings)
    sqli = [f for f in unique if f.category == "sast" and f.cwe.startswith("CWE-89")]
    assert len(sqli) == 1
    assert sqli[0].severity == "HIGH" and len(sqli[0].tools) == 1  # same tool, two rules


# -------------------------------------------------------------------- gate --
def test_vulnerable_build_fails_the_gate():
    rep = build_report(FIXTURES, POLICY, "post-deploy", META)
    assert rep["gate"]["decision"] == "FAIL"
    blocking = {f["rule_id"] for f in rep["findings"] if f["blocking"]}
    assert "CVE-2023-38545" in blocking          # critical with a fix -> blocks
    assert "CVE-2023-4911" not in blocking       # high but no fix yet -> reported only
    assert "CKV2_AWS_62" not in blocking         # LOW -> does not block


def test_clean_build_passes(tmp_path):
    for name in ("gitleaks", "semgrep", "trivy-fs", "trivy-image", "checkov"):
        (tmp_path / f"{name}.json").write_text(
            {"gitleaks": "[]", "semgrep": '{"results": []}', "checkov": "[]"}.get(name, '{"Results": []}'))
    rep = build_report(tmp_path, POLICY, "pre-deploy", META)
    assert rep["gate"]["decision"] == "PASS"
    assert rep["risk"] == {"score": 0, "grade": "A", "raw_weight": 0.0}


def test_gate_fails_closed_when_a_scanner_is_missing(tmp_path):
    (tmp_path / "semgrep.json").write_text('{"results": []}')
    rep = build_report(tmp_path, POLICY, "pre-deploy", META)
    assert rep["gate"]["decision"] == "FAIL"
    assert any("gitleaks" in r for r in rep["gate"]["reasons"])


def test_secret_blocks_even_if_severity_threshold_is_raised():
    f = Finding(tool="gitleaks", category="secret", rule_id="x", title="t", severity="LOW")
    gate = engine.evaluate_gate([f], {}, {"block_severities": ["CRITICAL"], "fail_if_scanner_missing": False}, [])
    assert gate["decision"] == "FAIL" and f.blocking


def test_max_findings_cap():
    fs = [Finding(tool="semgrep", category="sast", rule_id=str(i), title="t", severity="MEDIUM") for i in range(3)]
    gate = engine.evaluate_gate(fs, {}, {"max_findings": {"MEDIUM": 2}, "fail_if_scanner_missing": False}, [])
    assert gate["decision"] == "FAIL"


# ----------------------------------------------------------------- waivers --
def test_active_waiver_unblocks_and_expired_waiver_does_not():
    def make():
        return [Finding(tool="trivy-fs", category="dependency", rule_id="CVE-1", title="t",
                        severity="HIGH", resource="pkg", fix_available=True)]
    active = make()
    notes = engine.apply_waivers(active, [{"id": "CVE-1", "reason": "r", "approved_by": "lead",
                                           "expires": "2099-01-01"}], today=date(2026, 1, 1))
    assert active[0].waived and not notes
    assert engine.evaluate_gate(active, {}, {"fail_if_scanner_missing": False}, [])["decision"] == "PASS"

    expired = make()
    notes = engine.apply_waivers(expired, [{"id": "CVE-1", "expires": "2025-01-01"}], today=date(2026, 1, 1))
    assert not expired[0].waived and "expired" in notes[0]["note"]


# -------------------------------------------------------------- risk score --
def test_risk_score_grows_with_severity_and_is_bounded():
    def score(*sevs):
        fs = [Finding(tool="t", category="sast", rule_id=str(i), title="t", severity=s) for i, s in enumerate(sevs)]
        return engine.risk_score(fs, POLICY["risk"])["score"]
    assert score() == 0
    assert score("LOW") < score("MEDIUM") < score("HIGH") < score("CRITICAL")
    assert score(*["CRITICAL"] * 1000) == 100


def test_unfixable_vulnerabilities_weigh_less():
    fixable = Finding(tool="t", category="container", rule_id="a", title="t", severity="HIGH", fix_available=True)
    unfixable = Finding(tool="t", category="container", rule_id="b", title="t", severity="HIGH", fix_available=False)
    assert engine.risk_score([unfixable], {})["score"] < engine.risk_score([fixable], {})["score"]


# ---------------------------------------------------------- report + store --
def test_markdown_report_and_sqlite_store(tmp_path):
    rep = build_report(FIXTURES, POLICY, "post-deploy", META)
    md = report.to_markdown(rep)
    assert "Security gate FAILED" in md and "Hard-coded secret" in md and "`curl`" in md
    db = tmp_path / "s.db"
    store.save(rep, db)
    store.save(rep, db)  # importing the same build twice must not duplicate it
    con = sqlite3.connect(db)
    assert con.execute("SELECT COUNT(*) FROM builds").fetchone()[0] == 1
    assert con.execute("SELECT COUNT(*) FROM findings").fetchone()[0] == len(rep["findings"])


def test_cli_exit_codes(tmp_path):
    out = tmp_path / "out"
    code = main(["--reports-dir", str(FIXTURES), "--policy", str(ROOT / "policy" / "policy.yaml"),
                 "--out-dir", str(out), "--stage", "post-deploy", "--db", str(tmp_path / "db.sqlite")])
    assert code == 1
    data = json.loads((out / "security-report.json").read_text())
    assert data["gate"]["decision"] == "FAIL"
    assert (out / "security-report.md").exists()
    with pytest.raises(SystemExit):
        main(["--reports-dir", str(FIXTURES), "--stage", "no-such-stage", "--out-dir", str(out)])
