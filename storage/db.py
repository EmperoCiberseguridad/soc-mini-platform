import sqlite3
from datetime import datetime
import os

# =========================
# CONFIGURACIÓN ROBUSTA
# =========================

BASE_DIR = os.path.dirname(os.path.dirname(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data")
DB_PATH = os.path.join(DATA_DIR, "soc.db")

os.makedirs(DATA_DIR, exist_ok=True)

# =========================
# CONEXIÓN CENTRALIZADA
# =========================

def get_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

# =========================
# INICIALIZACIÓN DB
# =========================

def init_db():
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ip TEXT,
        event TEXT,
        user TEXT,
        endpoint TEXT,
        status INTEGER,
        timestamp TEXT
    )
    """)

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS alerts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        type TEXT,
        ip TEXT,
        severity TEXT,
        detail TEXT,
        timestamp TEXT
    )
    """)

    conn.commit()
    conn.close()

# =========================
# INSERT LOGS
# =========================

def insert_log(log: dict):
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
    INSERT INTO logs (ip, event, user, endpoint, status, timestamp)
    VALUES (?, ?, ?, ?, ?, ?)
    """, (
        log.get("ip", "unknown"),
        log.get("event", "unknown"),
        log.get("user"),
        log.get("endpoint"),
        log.get("status"),
        datetime.utcnow().isoformat()
    ))

    conn.commit()
    conn.close()

# =========================
# INSERT ALERTS
# =========================

def insert_alert(alert: dict):
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
    INSERT INTO alerts (type, ip, severity, detail, timestamp)
    VALUES (?, ?, ?, ?, ?)
    """, (
        alert.get("type", "UNKNOWN"),
        alert.get("ip", "unknown"),
        alert.get("severity", "LOW"),
        alert.get("detail", ""),
        datetime.utcnow().isoformat()
    ))

    conn.commit()
    conn.close()

# =========================
# CONSULTAS SEGURAS
# =========================

def get_logs(limit=100):
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
    SELECT * FROM logs
    ORDER BY id DESC
    LIMIT ?
    """, (limit,))

    rows = cursor.fetchall()
    conn.close()

    return [dict(row) for row in rows]

def get_alerts(limit=100):
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
    SELECT * FROM alerts
    ORDER BY id DESC
    LIMIT ?
    """, (limit,))

    rows = cursor.fetchall()
    conn.close()

    return [dict(row) for row in rows]
