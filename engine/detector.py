from collections import defaultdict

# Estado en memoria (simulación de SIEM)
ip_stats = defaultdict(lambda: {
    "failed_logins": 0,
    "port_scans": 0,
    "total_events": 0
})


# =========================
# CÁLCULO DE RIESGO
# =========================
def calculate_risk(ip: str) -> int:
    stats = ip_stats[ip]

    score = (
        stats["failed_logins"] * 10 +
        stats["port_scans"] * 25 +
        stats["total_events"] * 2
    )

    return min(score, 100)


# =========================
# ANALIZADOR PRINCIPAL
# =========================
def analyze_log(log: dict):
    if not isinstance(log, dict):
        return None

    ip = log.get("ip", "unknown")
    event = log.get("event", "unknown")

    stats = ip_stats[ip]
    stats["total_events"] += 1

    # Actualización de métricas
    if event == "login_failed":
        stats["failed_logins"] += 1

    elif event == "port_scan":
        stats["port_scans"] += 1

    risk = calculate_risk(ip)

    # =========================
    # REGLAS DE DETECCIÓN
    # =========================

    if risk >= 70:
        return {
            "type": "HIGH_RISK_IP",
            "ip": ip,
            "severity": "HIGH",
            "risk_score": risk,
            "detail": "Actividad maliciosa persistente detectada"
        }

    elif risk >= 40:
        return {
            "type": "SUSPICIOUS_IP",
            "ip": ip,
            "severity": "MEDIUM",
            "risk_score": risk,
            "detail": "Actividad sospechosa acumulada"
        }

    elif event == "port_scan":
        return {
            "type": "PORT_SCAN",
            "ip": ip,
            "severity": "MEDIUM",
            "risk_score": risk,
            "detail": "Escaneo de puertos detectado"
        }

    return None


# =========================
# UTILIDAD OPCIONAL (DEBUG)
# =========================
def get_ip_stats():
    """
    Devuelve el estado actual del sistema (útil para debugging o logs).
    """
    return dict(ip_stats)
