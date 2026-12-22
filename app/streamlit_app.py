"""GuardianMesh demo dashboard. Run with: streamlit run app/streamlit_app.py"""
from __future__ import annotations
import sys
from pathlib import Path
from datetime import datetime
import pandas as pd
import streamlit as st

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from src.detector import scan_url, scan_email

st.set_page_config(page_title="GuardianMesh | Threat Detection", page_icon="🛡️", layout="wide")
st.title("🛡️ GuardianMesh")
st.caption("Real-time phishing awareness demo · URL and email threat screening")

if "history" not in st.session_state:
    st.session_state.history = []

def record(result: dict, kind: str, value: str):
    st.session_state.history.insert(0, {
        "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "type": kind,
        "input": value[:120],
        "verdict": result["verdict"],
        "risk_score": result["risk_score"],
        "reasons": "; ".join(result["reasons"]),
    })

left, right = st.columns([1, 1])
with left:
    st.subheader("🔗 URL scanner")
    url = st.text_input("Enter a URL", placeholder="https://example.com/login")
    if st.button("Scan URL", type="primary", width="stretch"):
        if url.strip():
            result = scan_url(url.strip())
            record(result, "URL", url.strip())
            st.session_state.last_result = result
        else:
            st.warning("Enter a URL first.")
with right:
    st.subheader("✉️ Email scanner")
    email_text = st.text_area("Paste email content", height=125, placeholder="Dear customer, verify your account...")
    if st.button("Scan email", width="stretch"):
        if email_text.strip():
            result = scan_email(email_text.strip())
            record(result, "Email", email_text.strip())
            st.session_state.last_result = result
        else:
            st.warning("Paste email content first.")

if "last_result" in st.session_state:
    r = st.session_state.last_result
    st.divider()
    st.subheader("Latest scan")
    c1, c2, c3 = st.columns(3)
    c1.metric("Verdict", r["verdict"])
    c2.metric("Risk score", f"{r['risk_score']:.0f} / 100", help="Heuristic rule-count score, not a probability or model confidence.")
    c3.metric("Signals found", len(r["reasons"]))
    if r["verdict"] == "Potential phishing":
        st.warning("Suspicious indicators detected. Do not open links or share credentials until independently verified.")
    else:
        st.success("No strong phishing indicators were detected. This is not a guarantee that the content is safe.")
    if r["reasons"]:
        st.markdown("**Why it was flagged:**")
        for reason in r["reasons"]:
            st.write(f"• {reason}")

st.divider()
st.subheader("📊 Threat history")
history = pd.DataFrame(st.session_state.history)
if history.empty:
    st.info("Scans from this session will appear here.")
else:
    flagged = int((history["verdict"] == "Potential phishing").sum())
    a, b, c = st.columns(3)
    a.metric("Total scans", len(history))
    b.metric("Flagged", flagged)
    c.metric("Flag rate", f"{flagged / len(history) * 100:.1f}%")
    st.dataframe(history, width="stretch", hide_index=True)
    st.download_button("Download scan history (CSV)", history.to_csv(index=False).encode("utf-8"), "guardianmesh_history.csv", "text/csv")
    if st.button("Clear session history"):
        st.session_state.history = []
        st.rerun()

with st.expander("About this demo"):
    st.write("GuardianMesh is an educational phishing-awareness prototype. Its transparent heuristic scoring is not a production security engine, and a low risk score does not prove a URL or email is safe. The bundled sample data is illustrative, not the original PhishStorm dataset.")
