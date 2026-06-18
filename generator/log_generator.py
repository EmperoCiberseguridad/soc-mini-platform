import requests
import random
import time

API_URL = "http://api:8000/log"

ips_legitimas = [
    "192.168.1.10",
    "192.168.1.20",
    "10.0.0.5"
]

ips_maliciosas = [
    "185.199.110.1",
    "45.155.205.100",
    "123.45.67.89"
]

eventos_normales = [
    "login_success",
    "page_view",
    "file_access"
]

eventos_maliciosos = [
    "login_failed",
    "port_scan",
    "brute_force_attempt"
]

def generar_log():
    tipo = random.choices(
        ["normal", "malicioso"],
        weights=[0.7, 0.3]
    )[0]

    if tipo == "normal":
        return {
            "ip": random.choice(ips_legitimas),
            "event": random.choice(eventos_normales),
            "user": f"user{random.randint(1,5)}",
            "endpoint": "/home",
            "status": 200
        }

    return {
        "ip": random.choice(ips_maliciosas),
        "event": random.choice(eventos_maliciosos),
        "user": f"attacker{random.randint(1,3)}",
        "endpoint": "/login",
        "status": random.choice([401, 403, 500])
    }

def main():
    print("Generador de logs iniciado... SOC feeding ON")

    while True:
        log = generar_log()

        try:
            r = requests.post(API_URL, json=log)
            print(f"Enviado: {log} -> {r.json()}")
        except Exception as e:
            print(f"Error enviando log: {e}")

        time.sleep(1)

if __name__ == "__main__":
    main()
