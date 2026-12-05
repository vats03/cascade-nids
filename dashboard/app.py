"""Live SOC dashboard for the two-stage detector (Streamlit).

Deploy to Streamlit Community Cloud for a public live URL (not static): point it at
dashboard/app.py with dashboard/requirements.txt. It reads real pipeline output, either a
SQLite store (data/soc_events.db, written by the local FastAPI orchestrator for true live
monitoring) or a bundled dashboard/demo_events.json (so the hosted site shows real
recorded detections with no backend). A replay control streams events for a live feel.
"""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pandas as pd
import plotly.express as px
import streamlit as st

st.set_page_config(page_title="Two-Stage NIDS SOC", layout="wide", page_icon="🛡️")

DB = Path(__file__).resolve().parent.parent / "data" / "soc_events.db"
DEMO = Path(__file__).resolve().parent / "demo_events.json"


@st.cache_data(ttl=5)
def load_events() -> pd.DataFrame:
    if DB.exists():
        con = sqlite3.connect(f"file:{DB}?mode=ro", uri=True)
        try:
            df = pd.read_sql_query("SELECT * FROM alerts ORDER BY detected_at_utc", con)
        finally:
            con.close()
        return df
    if DEMO.exists():
        return pd.DataFrame(json.loads(DEMO.read_text()))
    return pd.DataFrame()


df = load_events()
st.title("🛡️ Two-Stage NIDS — SOC Monitor")
if df.empty:
    st.warning("No events yet. Run the pipeline to produce data/soc_events.db, or ship "
               "dashboard/demo_events.json. See docs/PROJECT_PLAN.md.")
    st.stop()

src = "live SQLite store" if DB.exists() else "recorded demo capture (replay)"
st.caption(f"Source: {src}. Stage 2 (LLM) fields appear once the fine-tune is deployed.")

# ---- replay control (live feel) ----
n = len(df)
with st.sidebar:
    st.header("Replay")
    shown = st.slider("Events streamed", 1, n, n)
    live = st.checkbox("Auto-advance (live)", value=False)
    st.caption("Auto-advance streams one event/sec to simulate real-time.")
view = df.iloc[:shown]

# ---- KPI strip ----
mal = (view["verdict"] == "MALICIOUS").sum()
esc = (view.get("decided_by") == "STAGE2").sum() if "decided_by" in view else 0
med_lat = view["latency_ms"].median() if "latency_ms" in view else float("nan")
c1, c2, c3, c4, c5 = st.columns(5)
c1.metric("Windows inspected", f"{shown:,}")
c2.metric("Threats flagged", f"{int(mal):,}")
c3.metric("Escalated to LLM", f"{int(esc):,}")
c4.metric("Benign cleared by Stage 1", f"{shown - int(esc):,}")
c5.metric("Median latency (ms)", f"{med_lat:,.1f}" if med_lat == med_lat else "n/a")

# ---- charts ----
left, right = st.columns(2)
with left:
    st.subheader("MITRE ATT&CK techniques")
    m = view[view["verdict"] == "MALICIOUS"]
    col = "mitre_technique_id" if "mitre_technique_id" in m else "mitre"
    if len(m) and col in m:
        counts = m[col].fillna("unknown").value_counts().reset_index()
        counts.columns = ["technique", "count"]
        st.plotly_chart(px.bar(counts, x="technique", y="count"), use_container_width=True)
    else:
        st.info("No malicious windows in view.")
with right:
    st.subheader("Cascade routing")
    routed = pd.DataFrame({"stage": ["Cleared by Stage 1", "Escalated to Stage 2"],
                           "count": [shown - int(esc), int(esc)]})
    st.plotly_chart(px.pie(routed, names="stage", values="count", hole=0.5),
                    use_container_width=True)

# ---- alert feed ----
st.subheader("Live alert feed")
cols = [c for c in ["detected_at_utc", "host_ip", "verdict", "severity",
                    "mitre_technique_id", "stage1_prob", "decided_by", "mitigation_action"]
        if c in view.columns]
feed = view[cols].iloc[::-1]
st.dataframe(feed.style.map(
    lambda v: "color: #e45757" if v == "MALICIOUS" else "", subset=["verdict"]
    ) if "verdict" in feed else feed, use_container_width=True, height=280)

# ---- drilldown ----
st.subheader("Deep forensics inspector")
ids = view.get("alert_id", view.index.astype(str))
pick = st.selectbox("Select an alert", list(ids)[::-1])
row = view[view.get("alert_id", view.index.astype(str)) == pick]
if len(row):
    r = row.iloc[0].to_dict()
    a, b = st.columns(2)
    with a:
        st.markdown("**Verdict / attribution**")
        st.json({k: r.get(k) for k in ("verdict", "severity", "attack_tier",
                 "mitre_technique_id", "owasp_web", "cve", "decided_by",
                 "stage1_prob", "override_name") if k in r})
    with b:
        st.markdown("**Stage-2 LLM reasoning**")
        s2 = r.get("stage2_json")
        st.json(json.loads(s2) if isinstance(s2, str) and s2 else {"status": "pending fine-tune"})
    if r.get("serialized_text"):
        st.markdown("**Serialized window (what the models see — sanitized)**")
        st.code(r["serialized_text"], language="text")

if live and shown < n:
    import time
    time.sleep(1)
    st.rerun()
