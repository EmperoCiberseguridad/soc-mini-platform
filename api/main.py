from fastapi import FastAPI
from api.models import Log
from engine.detector import analyze_log, ip_stats, calculate_risk
from storage.db import init_db, insert_log, insert_alert, get_logs, get_alerts

app = FastAPI(title="SOC Mini Platform")

init_db()

@app.post("/log")
def receive_log(log: Log):
    log_dict = log.model_dump()

    insert_log(log_dict)

    alert = analyze_log(log_dict)

    if alert:
        insert_alert(alert)

    return {
        "status": "received",
        "alert": alert
    }

@app.get("/logs")
def logs():
    return get_logs()

@app.get("/alerts")
def alerts():
    return get_alerts()

@app.get("/risk")
def risk_scores():
    return {
        ip: calculate_risk(ip)
        for ip in ip_stats.keys()
    }
