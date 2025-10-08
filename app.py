# ========================== app.py (v4.3, no-DB, no-auth) ===========================
import os
import stat
import time
import psutil
import random
import subprocess
from datetime import datetime, timedelta
from typing import Tuple, List
from dotenv import load_dotenv

import pandas as pd
import streamlit as st
import altair as alt
import plotly.express as px

# Sentence Transformers is optional (for FAQ)
try:
    from sentence_transformers import SentenceTransformer, util
    _HAS_ST = True
except Exception:
    _HAS_ST = False

from dotenv import load_dotenv

# ----------------- App Config -----------------
st.set_page_config(page_title="Local DevOps Dashboard", layout="wide")

APP_TITLE = "Local DevOps Dashboard (No-DB)"
HIST_CSV = "pipeline_history.csv"
WAF_CSV = "waf_events.csv"

# ----- Cross-platform SCRIPTS mapping -----
if os.name == "nt":
    SCRIPTS = {
        "Build": r"scripts\build.bat",
        "Test":  r"scripts\test.bat",
        "Deploy": r"scripts\deploy.bat",
    }
else:
    SCRIPTS = {
        "Build": "scripts/build.sh",
        "Test":  "scripts/test.sh",
        "Deploy": "scripts/deploy.sh",
    }

# ----------------- Bootstrap: demo scripts -----------------
os.makedirs("scripts", exist_ok=True)

if os.name == "nt":
    files = {
        r"scripts\build.bat": "@echo off\r\necho [BUILD] ok\r\n",
        r"scripts\test.bat":  "@echo off\r\necho [TEST] ok\r\n",
        r"scripts\deploy.bat":"@echo off\r\necho [DEPLOY] ok\r\n",
    }
else:
    files = {
        "scripts/build.sh": """#!/usr/bin/env bash
set -euo pipefail
echo '[BUILD] ok'
""",
        "scripts/test.sh":  """#!/usr/bin/env bash
set -euo pipefail
echo '[TEST] ok'
""",
        "scripts/deploy.sh":"""#!/usr/bin/env bash
set -euo pipefail
echo '[DEPLOY] ok'
""",
    }

for path, content in files.items():
    if not os.path.exists(path):
        with open(path, "w", newline="") as f:
            f.write(content)
        if os.name != "nt":
            os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

# ----------------- Data helpers (CSV/json, no DB) -----------------
load_dotenv(dotenv_path=".env")

FAQS = [
    {"question": "How to run the pipeline?", "answer": "Go to the Pipeline tab and click 'Run End-to-End Pipeline'."},
    {"question": "Where are secrets stored?", "answer": "In a local .env file (values are redacted in UI)."},
    {"question": "How can I see system resource usage?", "answer": "Open the Monitoring tab for live CPU and memory charts."},
    {"question": "How are logs shown?", "answer": "Logs stream live while each stage runs and are saved to history.csv."},
]

if _HAS_ST:
    @st.cache_resource
    def _faq_model():
        return SentenceTransformer('all-MiniLM-L6-v2')

    @st.cache_resource
    def _faq_embeddings():
        mdl = _faq_model()
        emb = mdl.encode([f['question'] for f in FAQS], normalize_embeddings=True)
        return emb

# Pipeline history
COLS = ["Stage", "Status", "StartedAt", "FinishedAt", "DurationSec"]

def read_history() -> pd.DataFrame:
    if not os.path.exists(HIST_CSV):
        return pd.DataFrame(columns=COLS)
    return pd.read_csv(HIST_CSV)

def write_history(df: pd.DataFrame):
    df.to_csv(HIST_CSV, index=False)

def append_history(row: dict):
    df = read_history()
    df.loc[len(df)] = [row.get(c, "") for c in COLS]
    write_history(df)

# WAF events
WAF_COLS = ["Time", "Event", "SourceIP"]

def read_waf() -> pd.DataFrame:
    if not os.path.exists(WAF_CSV):
        return pd.DataFrame(columns=WAF_COLS)
    return pd.read_csv(WAF_CSV)

def write_waf(df: pd.DataFrame):
    df.to_csv(WAF_CSV, index=False)

def append_waf(ev: dict):
    df = read_waf()
    df.loc[len(df)] = [ev.get(c, "") for c in WAF_COLS]
    write_waf(df)

# ----------------- Common helpers -----------------
def mask_value(val: str) -> str:
    if not val: return ""
    if len(val) <= 4: return "*" * len(val)
    return val[:2] + "*" * (len(val)-4) + val[-2:]

def run_command(cmd: str) -> Tuple[int, List[str]]:
    logs = []
    try:
        proc = subprocess.Popen(cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        while True:
            line = proc.stdout.readline()
            if line == '' and proc.poll() is not None:
                break
            if line:
                line = line.rstrip()
                logs.append(line)
                st.write(line)
        rc = proc.poll()
    except Exception as e:
        rc = 1
        logs.append(f"[ERROR] {e}")
    return rc, logs

def system_metrics_window(n=30):
    times = [datetime.now().replace(second=0, microsecond=0) - timedelta(seconds=10*i) for i in range(n)][::-1]
    cpu = [psutil.cpu_percent(interval=0.1) for _ in times]
    mem = [psutil.virtual_memory().percent for _ in times]
    return pd.DataFrame({"Time": times, "CPU %": cpu, "Memory %": mem})

# ----------------- Pages -----------------
def page_pipeline():
    st.title("End-to-End Pipeline (Local Execution)")
    st.caption("Runs your local ./scripts/* and streams logs. History is saved into pipeline_history.csv.")

    if st.button("Run End-to-End Pipeline", type="primary"):
        for stage, script in SCRIPTS.items():
            st.info(f"Running: {stage}")
            t0 = time.time()
            rc, logs = run_command(script)
            row = {
                "Stage": stage,
                "Status": "Succeeded" if rc == 0 else "Failed",
                "StartedAt": datetime.fromtimestamp(t0).isoformat(timespec='seconds'),
                "FinishedAt": datetime.now().isoformat(timespec='seconds'),
                "DurationSec": round(time.time()-t0, 2),
            }
            append_history(row)
            if rc != 0:
                st.error(f"{stage} failed — stopping pipeline.")
                break
        else:
            st.success("Pipeline finished!")

    st.write("### Pipeline History")
    df = read_history()
    st.dataframe(df, use_container_width=True)

    # ===== Visualizations (5 techniques + filters) =====
    st.markdown("### Visualizations")
    if df.empty:
        st.info("No history yet — upload a CSV in Security Center or run the pipeline.")
        return

    dfv = df.copy()
    dfv["StartedAt"] = pd.to_datetime(dfv["StartedAt"], errors="coerce")
    dfv["DurationSec"] = pd.to_numeric(dfv["DurationSec"], errors="coerce")
    dfv = dfv.dropna(subset=["StartedAt"])

    # ---- Filters
    c1, c2, c3 = st.columns(3)
    with c1:
        stage_filter = st.multiselect("Stage", sorted(dfv["Stage"].dropna().unique().tolist()))
    with c2:
        status_filter = st.multiselect("Status", sorted(dfv["Status"].dropna().unique().tolist()))
    with c3:
        min_date, max_date = dfv["StartedAt"].min().date(), dfv["StartedAt"].max().date()
        date_range = st.date_input("Date range", value=(min_date, max_date))

    f = dfv.copy()
    if stage_filter:
        f = f[f["Stage"].isin(stage_filter)]
    if status_filter:
        f = f[f["Status"].isin(status_filter)]
    if isinstance(date_range, tuple) and len(date_range) == 2:
        start_d = pd.to_datetime(date_range[0])
        end_d = pd.to_datetime(date_range[1]) + pd.Timedelta(days=1)
        f = f[(f["StartedAt"] >= start_d) & (f["StartedAt"] < end_d)]

    if f.empty:
        st.warning("No rows match the current filters.")
        return

    tab1, tab2, tab3, tab4, tab5 = st.tabs([
        "Daily Deployments vs Failures (Bar)",
        "Status Distribution (Donut)",
        "Duration Stats (Box)",
        "Cumulative Deployments (Area/Line)",
        "Run Density Heatmap",
    ])

    with tab1:
        tmp = f.copy()
        tmp["Date"] = tmp["StartedAt"].dt.date
        agg = tmp.groupby(["Date", "Status"]).size().reset_index(name="Count")
        chart = alt.Chart(agg).mark_bar().encode(
            x="Date:T",
            y="Count:Q",
            color="Status:N",
            tooltip=["Date:T", "Status:N", "Count:Q"],
        ).interactive()
        st.altair_chart(chart, use_container_width=True)

    with tab2:
        counts = f["Status"].value_counts().reset_index()
        counts.columns = ["Status", "Count"]
        fig = px.pie(counts, values="Count", names="Status", hole=0.55)
        st.plotly_chart(fig, use_container_width=True)

    with tab3:
        fig = px.box(f, x="Stage", y="DurationSec", color="Stage", points="suspectedoutliers")
        st.plotly_chart(fig, use_container_width=True)

    with tab4:
        tmp = f.copy()
        tmp["Date"] = tmp["StartedAt"].dt.date
        daily = tmp.groupby("Date").apply(lambda g: (g["Status"]=="Succeeded").sum()).reset_index(name="Deployments")
        daily["Cumulative"] = daily["Deployments"].cumsum()
        line = alt.Chart(daily).mark_area(opacity=0.4).encode(
            x="Date:T", y="Cumulative:Q", tooltip=["Date:T","Cumulative:Q"]
        ) + alt.Chart(daily).mark_line().encode(x="Date:T", y="Cumulative:Q")
        st.altair_chart(line, use_container_width=True)

    with tab5:
        tmp = f.copy()
        tmp["weekday"] = tmp["StartedAt"].dt.day_name()
        tmp["hour"] = tmp["StartedAt"].dt.hour
        grid = tmp.groupby(["weekday","hour"]).size().reset_index(name="count")
        cats = ["Monday","Tuesday","Wednesday","Thursday","Friday","Saturday","Sunday"]
        grid["weekday"] = pd.Categorical(grid["weekday"], ordered=True, categories=cats)
        heat = alt.Chart(grid).mark_rect().encode(
            x=alt.X("hour:O", title="Hour of day"),
            y=alt.Y("weekday:O", title="Weekday"),
            color=alt.Color("count:Q", title="Runs"),
            tooltip=["weekday","hour","count"]
        )
        st.altair_chart(heat, use_container_width=True)

def page_metrics():
    st.title("Metrics & Vulnerabilities")
    col1, col2 = st.columns(2)
    with col1:
        st.subheader("Recent Runs")
        df = read_history().head(20)
        st.dataframe(df, use_container_width=True)
    with col2:
        st.subheader("Vulnerabilities (demo)")
        vdf = pd.DataFrame({
            'Vulnerability': ['SQL Injection', 'XSS', 'Dependency Risk'],
            'Severity': ['High', 'Medium', 'Critical'],
            'Status': ['Resolved', 'Open', 'Open'],
            'FoundAt': [datetime.now().isoformat(timespec='seconds')]*3
        })
        st.dataframe(vdf, use_container_width=True)

    st.markdown("---")
    st.subheader("Quick Scanners (optional)")
    st.caption("If Bandit / Safety are installed, trigger them below (results shown in UI; no DB persistence).")
    col3, col4 = st.columns(2)
    if col3.button("Run Bandit (Python SAST)"):
        st.info("Running: bandit -r . -q")
        rc, logs = run_command("bandit -r . -q || true")
        st.code("\n".join([l for l in logs if l])[:5000])
    if col4.button("Run Safety (Dependencies)"):
        st.info("Running: safety check --full-report")
        rc, logs = run_command("safety check --full-report || true")
        st.code("\n".join(logs)[:5000])

def page_security():
    st.title("Security Center")

    st.subheader("WAF Events")
    waf_df = read_waf()
    st.dataframe(waf_df, use_container_width=True)
    colA, colB, colC = st.columns(3)
    with colA:
        if st.button("Simulate: Blocked SQLi"):
            append_waf({"Time": datetime.now().isoformat(timespec='seconds'), "Event": "Blocked suspicious SQLi", "SourceIP": f"192.168.1.{random.randint(2,254)}"})
            st.rerun()
    with colB:
        if st.button("Simulate: Allowed request"):
            append_waf({"Time": datetime.now().isoformat(timespec='seconds'), "Event": "Allowed normal request", "SourceIP": f"10.0.0.{random.randint(2,254)}"})
            st.rerun()
    with colC:
        if st.button("Clear (last 50)"):
            df = read_waf()
            df = df.iloc[:-50] if len(df) > 50 else pd.DataFrame(columns=WAF_COLS)
            write_waf(df)
            st.rerun()

    # --- WAF visualizations
    st.markdown("### WAF Visualizations")
    if not waf_df.empty:
        waf_dfv = waf_df.copy()
        waf_dfv["Time"] = pd.to_datetime(waf_dfv["Time"], errors="coerce")
        waf_dfv = waf_dfv.dropna(subset=["Time"])
        waf_dfv["Date"] = waf_dfv["Time"].dt.date

        c1, c2 = st.columns(2)
        with c1:
            daily = waf_dfv.groupby(["Date","Event"]).size().reset_index(name="Count")
            area = alt.Chart(daily).mark_area(opacity=0.4).encode(
                x="Date:T", y="Count:Q", color="Event:N", tooltip=["Date:T","Event:N","Count:Q"]
            ).interactive()
            st.altair_chart(area, use_container_width=True)
        with c2:
            top = waf_dfv["SourceIP"].value_counts().head(15).reset_index()
            top.columns = ["SourceIP","Count"]
            fig = px.bar(top, x="SourceIP", y="Count")
            st.plotly_chart(fig, use_container_width=True)
    else:
        st.info("No WAF events yet — upload CSVs below or simulate a few.")

    st.markdown("---")
    st.subheader("Secrets (.env) — values redacted")
    st.caption("Manage a local .env file here. UI shows masked values.")
    items = []
    if os.path.exists('.env'):
        for line in open('.env','r').read().splitlines():
            if '=' in line and not line.strip().startswith('#'):
                k, v = line.split('=', 1)
                v = v.strip()
                items.append({"Key": k.strip(), "Value": (v[:2] + '*'*(max(0,len(v)-4)) + v[-2:]) if len(v) > 4 else '*'*len(v)})
    st.table(pd.DataFrame(items))

    uploaded = st.file_uploader("Upload/Replace .env", type=["env","txt","conf"], accept_multiple_files=False)
    if uploaded:
        content = uploaded.getvalue().decode('utf-8')
        with open('.env','w') as f:
            f.write(content)
        st.success(".env saved.")
        st.rerun()

    st.write("Add / Update a single key")
    k = st.text_input("Key")
    v = st.text_input("Value", type="password")
    if st.button("Upsert key"):
        lines = []
        if os.path.exists('.env'):
            lines = open('.env','r').read().splitlines()
        key_found = False
        for i, line in enumerate(lines):
            if '=' in line and line.split('=',1)[0].strip() == k:
                lines[i] = f"{k}={v}"
                key_found = True
                break
        if not key_found:
            lines.append(f"{k}={v}")
        with open('.env','w') as f:
            f.write("\n".join(lines) + "\n")
        st.success("Key updated.")
        st.rerun()

    # ---- Bulk import/export CSVs (No-DB) ----
    st.markdown("---")
    st.subheader("Bulk data import/export")

    colI, colJ = st.columns(2)

    with colI:
        st.write("**Import pipeline_history (CSV)**")
        st.caption("Expected columns: Stage, Status, StartedAt, FinishedAt, DurationSec")
        mode_hist = st.radio("Mode", ["Append","Replace"], key="hist_mode", horizontal=True)
        up_hist = st.file_uploader("Upload pipeline_history.csv", type=["csv"], accept_multiple_files=False, key="hist_csv")
        if up_hist is not None:
            try:
                dfh = pd.read_csv(up_hist)
                required = {"Stage","Status","StartedAt","FinishedAt","DurationSec"}
                if not required.issubset(dfh.columns):
                    st.error(f"Missing columns. Need: {sorted(required)}")
                else:
                    if mode_hist == "Replace":
                        write_history(dfh[["Stage","Status","StartedAt","FinishedAt","DurationSec"]])
                    else:
                        cur = read_history()
                        merged = pd.concat([cur, dfh[["Stage","Status","StartedAt","FinishedAt","DurationSec"]]], ignore_index=True)
                        write_history(merged)
                    st.success(f"Imported {len(dfh)} rows into {HIST_CSV}.")
                    st.rerun()
            except Exception as e:
                st.error(f"Import failed: {e}")

    with colJ:
        st.write("**Import waf_events (CSV)**")
        st.caption("Expected columns: Time, Event, SourceIP")
        mode_waf = st.radio("Mode", ["Append","Replace"], key="waf_mode", horizontal=True)
        up_waf = st.file_uploader("Upload waf_events.csv", type=["csv"], accept_multiple_files=False, key="waf_csv")
        if up_waf is not None:
            try:
                dfw = pd.read_csv(up_waf)
                required = {"Time","Event","SourceIP"}
                if not required.issubset(dfw.columns):
                    st.error(f"Missing columns. Need: {sorted(required)}")
                else:
                    if mode_waf == "Replace":
                        write_waf(dfw[["Time","Event","SourceIP"]])
                    else:
                        cur = read_waf()
                        merged = pd.concat([cur, dfw[["Time","Event","SourceIP"]]], ignore_index=True)
                        write_waf(merged)
                    st.success(f"Imported {len(dfw)} rows into {WAF_CSV}.")
                    st.rerun()
            except Exception as e:
                st.error(f"Import failed: {e}")

    # Export buttons
    exp1, exp2 = st.columns(2)
    with exp1:
        dfh = read_history()
        st.download_button("Download pipeline_history.csv", dfh.to_csv(index=False).encode('utf-8'),
                           file_name="pipeline_history.csv", mime="text/csv")
    with exp2:
        dfw = read_waf()
        st.download_button("Download waf_events.csv", dfw.to_csv(index=False).encode('utf-8'),
                           file_name="waf_events.csv", mime="text/csv")

def page_monitoring():
    st.title("Live System Monitoring")
    st.caption("CPU & Memory sampled every ~0.1s over last ~30×10s intervals.")
    if st.button("Refresh Metrics"):
        st.rerun()
    df = system_metrics_window(n=30)
    st.line_chart(df.set_index('Time')[['CPU %','Memory %']])

def page_faq():
    st.title("AI FAQ Chatbot (No-DB)")
    q = st.text_input("Ask any DevOps/CI/CD/Monitoring question:")
    if q:
        if _HAS_ST:
            try:
                mdl = _faq_model()
                emb_all = _faq_embeddings()
                emb_q = mdl.encode([q], normalize_embeddings=True)
                idx = int(util.cos_sim(emb_q, emb_all)[0].argmax())
                ans = FAQS[idx]['answer']
            except Exception:
                ans = "Embeddings failed. Ensure 'sentence-transformers' is installed."
        else:
            # fallback: keyword match
            low = q.lower()
            candidates = [(faq['answer'], sum(int(k in low) for k in faq['question'].lower().split())) for faq in FAQS]
            ans = max(candidates, key=lambda x: x[1])[0] if candidates else ""
        st.success(ans)

    st.markdown("---")
    st.subheader("Examples")
    for row in FAQS[:8]:
        st.write("- ", row['question'])

# ----------------- Main -----------------
st.sidebar.title("Navigation")
page = st.sidebar.radio("Go to", ["Pipeline","Metrics","Security Center","Monitoring","AI FAQ"], index=0)

if page == "Pipeline":
    page_pipeline()
elif page == "Metrics":
    page_metrics()
elif page == "Security Center":
    page_security()
elif page == "Monitoring":
    page_monitoring()
elif page == "AI FAQ":
    page_faq()

# Footer
st.markdown("""
<hr/>
<center><sub><b>Local DevOps Dashboard | No DB | Real Logs & Metrics | Cross-platform | Extendable</b></sub></center>
""", unsafe_allow_html=True)
