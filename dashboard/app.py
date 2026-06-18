import streamlit as st
import sqlite3
import pandas as pd

DB_PATH = "data/soc.db"

def load_df(query):
    conn = sqlite3.connect(DB_PATH)
    df = pd.read_sql_query(query, conn)
    conn.close()
    return df

st.set_page_config(page_title="SOC Mini Platform", layout="wide")

st.title("SOC Mini Platform - Security Dashboard")

menu = st.sidebar.selectbox(
    "Panel",
    ["Overview", "Logs", "Alerts", "Threat Intelligence"]
)

# ---------------- OVERVIEW ----------------
if menu == "Overview":

    st.subheader("Resumen de actividad")

    logs = load_df("SELECT * FROM logs")
    alerts = load_df("SELECT * FROM alerts")

    col1, col2, col3 = st.columns(3)

    col1.metric("Total Logs", len(logs))
    col2.metric("Total Alerts", len(alerts))

    if len(alerts) > 0:
        high = alerts[alerts["severity"] == "HIGH"]
        col3.metric("High Severity", len(high))
    else:
        col3.metric("High Severity", 0)

    st.divider()

    st.subheader("Actividad por evento")

    event_counts = logs["event"].value_counts()
    st.bar_chart(event_counts)

# ---------------- LOGS ----------------
elif menu == "Logs":

    st.subheader("Logs recientes")

    df = load_df("SELECT * FROM logs ORDER BY id DESC LIMIT 200")
    st.dataframe(df, use_container_width=True)

# ---------------- ALERTS ----------------
elif menu == "Alerts":

    st.subheader("Alertas de seguridad")

    df = load_df("SELECT * FROM alerts ORDER BY id DESC LIMIT 200")
    st.dataframe(df, use_container_width=True)

    st.subheader("Distribución de severidad")

    if len(df) > 0:
        severity = df["severity"].value_counts()
        st.bar_chart(severity)

# ---------------- THREAT INTEL ----------------
elif menu == "Threat Intelligence":

    st.subheader("Top IPs sospechosas")

    logs = load_df("SELECT * FROM logs")

    if len(logs) > 0:
        top_ips = logs["ip"].value_counts().head(10)
        st.bar_chart(top_ips)

    st.subheader("Eventos sospechosos")

    suspicious = logs[logs["event"].isin(["port_scan", "brute_force_attempt", "login_failed"])]

    st.dataframe(suspicious)

elif menu == "Threat Intelligence":

    st.subheader("Scoring de riesgo por IP")

    logs = load_df("SELECT * FROM logs")

    if len(logs) > 0:

        risk_data = logs["ip"].value_counts().reset_index()
        risk_data.columns = ["ip", "count"]

        st.bar_chart(risk_data.set_index("ip"))

    st.subheader("Actividad sospechosa avanzada")

    alerts = load_df("SELECT * FROM alerts")

    if len(alerts) > 0:
        st.dataframe(alerts.sort_values(by="severity", ascending=False))
