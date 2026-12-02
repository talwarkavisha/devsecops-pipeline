"""
Security dashboard - shows every pipeline run stored in data/security.db.

Run:   streamlit run dashboard/app.py
Data:  scripts/local_scan.sh saves local runs automatically;
       scripts/fetch_github_reports.sh downloads runs from GitHub Actions.
"""
from __future__ import annotations

import json
import math
import sqlite3
import sys
import tempfile
from pathlib import Path

import altair as alt
import pandas as pd
import streamlit as st

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from aggregator import store  # noqa: E402
from aggregator.models import CATEGORIES, SEVERITIES  # noqa: E402

DEFAULT_DB = ROOT / "data" / "security.db"
# Severity uses the fixed status colours (always shown with a text label too).
SEV_COLORS = {"CRITICAL": "#dc3c3d", "HIGH": "#f18a59", "MEDIUM": "#fbb315", "LOW": "#8a94a6", "INFO": "#c5cad3"}
SEV_ICON = {"CRITICAL": "🟥", "HIGH": "🟧", "MEDIUM": "🟨", "LOW": "🟦", "INFO": "⬜"}
CAT_ORDER = ["secret", "sast", "iac", "dast", "dependency", "container"]

st.set_page_config(page_title="DevSecOps Security Dashboard", page_icon="🛡️", layout="wide")


# ------------------------------------------------------------------ data --
@st.cache_data(ttl=10)
def load_builds(db: str) -> pd.DataFrame:
    with sqlite3.connect(db) as con:
        df = pd.read_sql("SELECT * FROM builds ORDER BY timestamp", con)
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    df["label"] = df["timestamp"].dt.strftime("%d %b %H:%M") + " · " + df["branch"] + " · " + df["commit_sha"]
    return df


@st.cache_data(ttl=10)
def load_findings(db: str, build_id: str) -> pd.DataFrame:
    with sqlite3.connect(db) as con:
        return pd.read_sql("SELECT * FROM findings WHERE build_id = ?", con, params=(build_id,))


def severity_matrix(agg: pd.DataFrame, order: list[str]):
    """Rows = type of problem, columns = severity, number written in each cell.
    Counts range from 1 to 10,000+, so cell strength follows log(count) and the
    exact number is always printed - nothing is hidden by the scale."""
    agg = agg.copy()
    agg["strength"] = agg["count"].map(lambda n: 0.25 + 0.75 * min(1.0, math.log10(n + 1) / 4))
    base = alt.Chart(agg).encode(
        x=alt.X("severity:N", title=None, sort=SEVERITIES, axis=alt.Axis(orient="top", labelAngle=0)),
        y=alt.Y("type:N", title=None, sort=order, axis=alt.Axis(labelLimit=260)),
        tooltip=[alt.Tooltip("type:N", title="Type"), alt.Tooltip("severity:N", title="Severity"),
                 alt.Tooltip("count:Q", title="Findings", format=",")])
    cells = base.mark_rect(cornerRadius=4, stroke="white", strokeWidth=2).encode(
        color=alt.Color("severity:N", legend=None,
                        scale=alt.Scale(domain=list(SEV_COLORS), range=list(SEV_COLORS.values()))),
        opacity=alt.Opacity("strength:Q", legend=None, scale=None))
    labels = base.mark_text(fontSize=14, fontWeight="bold", color="#191919").encode(
        text=alt.Text("count:Q", format=","))
    return (cells + labels).properties(height=56 * len(order))


# --------------------------------------------------------------- sidebar --
st.sidebar.title("🛡️ DevSecOps")
db_path = st.sidebar.text_input("Database", str(DEFAULT_DB))
uploaded = st.sidebar.file_uploader("Import a security-report.json", type="json")
if uploaded is not None:
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
        tmp.write(uploaded.getvalue())
    try:
        bid = store.import_file(Path(tmp.name), Path(db_path))
        st.sidebar.success(f"Imported build {bid}")
        st.cache_data.clear()
    except (KeyError, json.JSONDecodeError) as exc:
        st.sidebar.error(f"Not a valid security report: {exc}")

if not Path(db_path).exists():
    st.title("Security dashboard")
    st.info("No data yet. Run `./scripts/local_scan.sh`, or import a `security-report.json` "
            "downloaded from a GitHub Actions run.")
    st.stop()

builds = load_builds(db_path)
if builds.empty:
    st.info("The database has no builds yet.")
    st.stop()

labels = builds["label"].tolist()[::-1]  # newest first
choice = st.sidebar.selectbox("Build", labels, index=0)
current = builds[builds["label"] == choice].iloc[0]
pos = builds.index[builds["label"] == choice][0]
previous = builds.loc[pos - 1] if pos > 0 else None
findings = load_findings(db_path, current["build_id"])

# ---------------------------------------------------------------- header --
passed = current["decision"] == "PASS"
st.title("Security dashboard")
st.caption(f"Build `{current['build_id']}` · branch `{current['branch']}` · commit `{current['commit_sha']}` · "
           f"stage `{current['stage']}` · {current['timestamp']:%d %b %Y %H:%M} UTC")
if passed:
    st.success("✅ **Security gate PASSED** - this build was allowed to deploy.")
else:
    reasons = json.loads(current["reasons"] or "[]")
    st.error("❌ **Security gate FAILED - deployment blocked.**  \n" + "  \n".join(f"• {r}" for r in reasons))


def delta(col):
    return None if previous is None else int(current[col] - previous[col])


c1, c2, c3, c4, c5 = st.columns(5)
c1.metric(f"Risk score · grade {current['grade']}", f"{current['risk_score']}/100",
          delta=delta("risk_score"), delta_color="inverse")
c2.metric("Blocking findings", int(current["blocking"]), delta=delta("blocking"), delta_color="inverse")
c3.metric("Unique findings", f"{int(current['total']):,}", delta=delta("total"), delta_color="inverse")
c4.metric("Critical + High", f"{int(current['critical'] + current['high']):,}",
          delta=None if previous is None else int(current["critical"] + current["high"]
                                                  - previous["critical"] - previous["high"]),
          delta_color="inverse")
c5.metric("Duplicates merged", int(current["duplicates_removed"]))

tab_overview, tab_findings, tab_fix, tab_compare, tab_trend = st.tabs(
    ["Overview", "Findings", "Fix plan", "What changed", "Trend"])

# -------------------------------------------------------------- overview --
with tab_overview:
    left, right = st.columns([3, 2])
    with left:
        st.subheader("Findings by type and severity")
        if findings.empty:
            st.info("No findings in this build. 🎉")
        else:
            agg = findings.groupby(["category", "severity"]).size().reset_index(name="count")
            agg["type"] = agg["category"].map(CATEGORIES)
            order = [CATEGORIES[c] for c in CAT_ORDER if c in set(agg["category"])]
            st.altair_chart(severity_matrix(agg, order), use_container_width=True)
            st.caption("Each cell is the number of findings. Darker cells hold more findings "
                       "(log scale, because one container image can hold thousands of OS CVEs).")
    with right:
        st.subheader("Scanners")
        scanners = json.loads(current["scanners"] or "{}")
        icon = {"ok": "✅ ok", "missing": "➖ missing", "error": "⚠️ error"}
        st.dataframe(pd.DataFrame([{"Scanner": t, "Status": icon.get(s["status"], s["status"]),
                                    "Raw findings": s["findings"]} for t, s in scanners.items()]),
                     hide_index=True, use_container_width=True)
        st.subheader("Blocking by type")
        blk = findings[findings["blocking"] == 1]
        if blk.empty:
            st.write("Nothing is blocking this build.")
        else:
            counts = blk["category"].value_counts()
            st.dataframe(pd.DataFrame({"Type": [CATEGORIES[c] for c in counts.index],
                                       "Blocking": counts.values}),
                         hide_index=True, use_container_width=True)

# -------------------------------------------------------------- findings --
with tab_findings:
    f1, f2, f3 = st.columns([2, 2, 1])
    cats = f1.multiselect("Type", [c for c in CAT_ORDER if c in set(findings["category"])],
                          format_func=lambda c: CATEGORIES[c])
    sevs = f2.multiselect("Severity", SEVERITIES)
    only_blocking = f3.toggle("Blocking only", value=True)
    view = findings
    if cats:
        view = view[view["category"].isin(cats)]
    if sevs:
        view = view[view["severity"].isin(sevs)]
    if only_blocking:
        view = view[view["blocking"] == 1]
    view = view.assign(
        sev_rank=view["severity"].map({s: i for i, s in enumerate(SEVERITIES)}),
        cat_rank=view["category"].map({c: i for i, c in enumerate(CAT_ORDER)}),
        Severity=view["severity"].map(lambda s: f"{SEV_ICON[s]} {s}"),
        Type=view["category"].map(CATEGORIES),
    ).sort_values(["cat_rank", "sev_rank"])
    st.caption(f"{len(view):,} of {len(findings):,} findings")
    st.dataframe(view[["Severity", "Type", "title", "location", "remediation", "tools", "rule_id"]]
                 .rename(columns={"title": "Problem", "location": "Where", "remediation": "How to fix",
                                  "tools": "Found by", "rule_id": "Rule / CVE"}).head(2000),
                 hide_index=True, use_container_width=True, height=520)

# -------------------------------------------------------------- fix plan --
with tab_fix:
    st.subheader("Upgrade plan for vulnerable packages")
    st.write("One upgrade usually fixes many CVEs. Packages are ranked by how many "
             "blocking vulnerabilities the upgrade removes.")
    vulns = findings[findings["category"].isin(["dependency", "container"]) & (findings["fix_available"] == 1)]
    if vulns.empty:
        st.info("No fixable library or OS vulnerabilities.")
    else:
        def best_fix(versions):
            vs = {v.strip() for s in versions for v in str(s).split(",") if v.strip()}
            return max(vs, key=lambda v: [int(p) if p.isdigit() else p for p in
                                          v.replace("-", ".").replace(":", ".").replace("+", ".").split(".")])
        plan = (vulns.groupby(["category", "resource", "installed_version"])
                .agg(cves=("rule_id", "count"), blocking=("blocking", "sum"),
                     critical=("severity", lambda s: int((s == "CRITICAL").sum())),
                     upgrade_to=("fixed_version", best_fix))
                .reset_index().sort_values(["blocking", "critical", "cves"], ascending=False))
        plan["category"] = plan["category"].map({"dependency": "📦 library", "container": "🐳 OS package"})
        st.dataframe(plan.rename(columns={"category": "Kind", "resource": "Package",
                                          "installed_version": "Installed", "cves": "CVEs fixed",
                                          "blocking": "Blocking fixed", "critical": "Critical fixed",
                                          "upgrade_to": "Upgrade to"}),
                     hide_index=True, use_container_width=True, height=min(480, 36 * (len(plan) + 1) + 4))
        if (findings["category"] == "container").sum() > 100:
            st.warning("The image has a very large number of OS-package CVEs. Switching to a newer, "
                       "smaller base image (for example `python:3.12-slim`) removes most of them at once.")

# --------------------------------------------------------------- compare --
with tab_compare:
    if previous is None:
        st.info("This is the first build - nothing to compare with yet.")
    else:
        prev_f = load_findings(db_path, previous["build_id"])
        now_ids, prev_ids = set(findings["fingerprint"]), set(prev_f["fingerprint"])
        fixed = prev_f[prev_f["fingerprint"].isin(prev_ids - now_ids)]
        new = findings[findings["fingerprint"].isin(now_ids - prev_ids)]
        st.write(f"Compared with the previous build `{previous['build_id']}` ({previous['label']}):")
        a, b, c = st.columns(3)
        a.metric("Fixed", f"{len(fixed):,}")
        b.metric("New", f"{len(new):,}")
        c.metric("Still open", f"{len(now_ids & prev_ids):,}")
        def pretty(df):
            df = df.assign(r=df["category"].map({c: i for i, c in enumerate(CAT_ORDER)}),
                           s=df["severity"].map({v: i for i, v in enumerate(SEVERITIES)}))
            df = df.sort_values(["r", "s"])
            return pd.DataFrame({"Severity": df["severity"].map(lambda v: f"{SEV_ICON[v]} {v}"),
                                 "Type": df["category"].map(CATEGORIES), "Problem": df["title"],
                                 "Where": df["location"]}).head(500)
        st.markdown("**✅ Fixed since the previous build** (developer's own issues first)")
        st.dataframe(pretty(fixed), hide_index=True, use_container_width=True)
        st.markdown("**🆕 New in this build**")
        st.dataframe(pretty(new), hide_index=True, use_container_width=True)

# ----------------------------------------------------------------- trend --
with tab_trend:
    if len(builds) < 2:
        st.info("Run the pipeline at least twice to see a trend.")
    else:
        trend = builds.assign(build=[f"#{i + 1} {b} {c}" for i, (b, c) in
                                     enumerate(zip(builds["branch"], builds["commit_sha"]))])
        base = alt.Chart(trend).encode(
            x=alt.X("build:N", title="Build (oldest → newest)", sort=list(trend["build"]),
                    axis=alt.Axis(labelAngle=0, labelLimit=160)),
            tooltip=["build_id", "branch", "commit_sha", "decision", "risk_score", "blocking", "total"])
        st.subheader("Risk score per build")
        st.altair_chart(base.mark_line(strokeWidth=2, point=alt.OverlayMarkDef(size=80, filled=True))
                        .encode(y=alt.Y("risk_score:Q", title="Risk score", scale=alt.Scale(domain=[0, 100]))),
                        use_container_width=True)
        st.subheader("Blocking findings per build")
        st.altair_chart(base.mark_bar(cornerRadiusEnd=4, width=28, color="#dc3c3d")
                        .encode(y=alt.Y("blocking:Q", title="Blocking findings")),
                        use_container_width=True)
        st.dataframe(builds[["timestamp", "build_id", "branch", "commit_sha", "decision", "risk_score",
                             "grade", "blocking", "total", "critical", "high"]].iloc[::-1],
                     hide_index=True, use_container_width=True)
