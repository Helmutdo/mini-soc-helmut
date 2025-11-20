import re
from datetime import datetime, timedelta
from pathlib import Path


# Configuración básica
LOG_PATH = Path("../data/auth.log")
FAILED_PATTERN = re.compile(
    r"^(?P<month>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+\S+\s+sshd\[\d+\]: Failed password for.*from (?P<ip>\d+\.\d+\.\d+\.\d+)"
)

# Ventana de tiempo para considerar intentos (en minutos)
WINDOW_MINUTES = 5
# Umbral de intentos fallidos para alertar
THRESHOLD = 3

MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4,
    "May": 5, "Jun": 6, "Jul": 7, "Aug": 8,
    "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}

# Alertas y donde guardarlas
ALERT_LOG = Path("../data/alerts.log")

def save_alerts(alerts):
    with ALERT_LOG.open("a") as f:
        for a in alerts:
            line = f"[ALERT] {a['timestamp']} - {a['ip']} - {a['count']} failed attempts\n"
            f.write(line)

def parse_line(line: str, year: int) -> tuple[datetime, str] | None:
    """Parsea una línea de log y devuelve (timestamp, ip) si es un fallo de login."""
    m = FAILED_PATTERN.match(line)
    if not m:
        return None

    month = MONTHS[m.group("month")]
    day = int(m.group("day"))
    time_str = m.group("time")
    hour, minute, second = map(int, time_str.split(":"))
    ts = datetime(year=year, month=month, day=day,
                  hour=hour, minute=minute, second=second)
    ip = m.group("ip")
    return ts, ip


def load_failed_attempts(log_path: Path) -> list[tuple[datetime, str]]:
    """Carga todos los intentos fallidos desde el log."""
    attempts: list[tuple[datetime, str]] = []
    current_year = datetime.now().year

    with log_path.open() as f:
        for line in f:
            parsed = parse_line(line, current_year)
            if parsed:
                attempts.append(parsed)

    return attempts


def detect_bruteforce(attempts: list[tuple[datetime, str]]) -> list[dict]:
    """
    Detecta IPs con demasiados intentos fallidos en la ventana de tiempo.
    Retorna una lista de alertas.
    """
    alerts: list[dict] = []

    # Ordenar por tiempo por si acaso
    attempts.sort(key=lambda x: x[0])
    window = timedelta(minutes=WINDOW_MINUTES)

    # Para cada intento, contamos cuántos de la misma IP hay en la ventana anterior
    for i in range(len(attempts)):
        ts_i, ip_i = attempts[i]
        # miramos hacia atrás
        count = 1
        j = i - 1
        while j >= 0:
            ts_j, ip_j = attempts[j]
            if ip_j != ip_i:
                j -= 1
                continue
            if ts_i - ts_j <= window:
                count += 1
                j -= 1
            else:
                break

        if count >= THRESHOLD:
            alerts.append(
                {
                    "ip": ip_i,
                    "timestamp": ts_i.isoformat(),
                    "count": count,
                }
            )

    # Eliminar duplicados simples (misma IP, mismo timestamp y count)
    unique_alerts = []
    seen = set()
    for a in alerts:
        key = (a["ip"], a["timestamp"], a["count"])
        if key not in seen:
            seen.add(key)
            unique_alerts.append(a)

    return unique_alerts


def main():
    if not LOG_PATH.exists():
        print(f"[!] Log file not found: {LOG_PATH}")
        return

    attempts = load_failed_attempts(LOG_PATH)

    if not attempts:
        print("[i] No failed login attempts found.")
        return

    alerts = detect_bruteforce(attempts)

    print(f"[i] Total failed attempts parsed: {len(attempts)}")
    if not alerts:
        print("[i] No suspicious IPs over threshold.")
        return

    print("\n[!] Suspicious activity detected:")
    for a in alerts:
        print(
            f" - IP {a['ip']} with {a['count']} failed attempts "
            f"within {WINDOW_MINUTES} minutes (last at {a['timestamp']})"
        )
    if alerts:
        save_alerts(alerts)
        print(f"[i] Alerts saved to {ALERT_LOG}")


if __name__ == "__main__":
    main()
