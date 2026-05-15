import json
from datetime import datetime, timedelta, timezone
import random

from app.config import DATA_DIR, RAW_EVENTS_PATH, load_employees_config


def event(event_id, ts, source, category, event_type, action, outcome, employee,
          source_ip=None, destination_ip=None, host=None, process=None, file_path=None,
          severity="low", message=""):
    return {
        "event_id": event_id,
        "timestamp": ts.isoformat(),
        "source": source,
        "event_category": category,
        "event_type": event_type,
        "action": action,
        "outcome": outcome,
        "employee_id": employee.get("employee_id"),
        "user": employee.get("user"),
        "full_name": employee.get("full_name"),
        "department": employee.get("department"),
        "role": employee.get("role"),
        "source_ip": source_ip or employee.get("expected_ips", [None])[0],
        "destination_ip": destination_ip,
        "host": host or employee.get("usual_hosts", [None])[0],
        "process": process,
        "asset": file_path,
        "file_path": file_path,
        "resource_type": "file" if file_path else None,
        "severity": severity,
        "message": message,
    }


def generate_events():
    random.seed(42)
    cfg = load_employees_config()
    employees = cfg["employees"]
    critical_files = cfg["critical_files"]
    base = datetime(2026, 5, 1, 8, 0, tzinfo=timezone.utc)
    events = []
    counter = 1

    # Робочий місяць: звичайна активність працівників у робочі дні.
    for day in range(1, 29):
        current = datetime(2026, 5, day, 8, 0, tzinfo=timezone.utc)
        if current.weekday() >= 5:
            continue
        for emp in employees:
            if random.random() < 0.86:
                login_time = current + timedelta(minutes=random.randint(0, 90))
                ip = emp["expected_ips"][0]
                host = random.choice(emp["usual_hosts"])
                events.append(event(f"EVT-{counter:05d}", login_time, "windows", "authentication", "start", "login", "success", emp, source_ip=ip, host=host, severity="low", message="Звичайний успішний вхід працівника")); counter += 1
                for _ in range(random.randint(1, 3)):
                    file_path = random.choice(emp["usual_files"])
                    ts = login_time + timedelta(minutes=random.randint(5, 420))
                    events.append(event(f"EVT-{counter:05d}", ts, "file_server", "access", "info", random.choice(["read", "open"]), "success", emp, source_ip=ip, host=host, file_path=file_path, severity="low", message="Звичайне звернення до робочого файлу")); counter += 1

    # Інцидент: Олег Олександрович у вівторок звертається зі сторонньої IP до критичного файлу.
    oleh = next(e for e in employees if e["user"] == "oleh.oleksandrovych")
    incident_time = datetime(2026, 5, 12, 10, 18, tzinfo=timezone.utc)
    events.append(event(f"EVT-{counter:05d}", incident_time, "windows", "authentication", "start", "login", "success", oleh, source_ip="198.51.100.77", host="WS-CUSTOMS-01", severity="critical", message="Вхід Олега Олександровича з нетипової зовнішньої IP-адреси")); counter += 1
    events.append(event(f"EVT-{counter:05d}", incident_time + timedelta(minutes=3), "file_server", "access", "info", "read", "success", oleh, source_ip="198.51.100.77", host="SRV-FILE-01", file_path="/customs/risk_profiles/internal_risk_profiles.xlsx", severity="critical", message="Звернення до критичного файлу профілів ризику")); counter += 1

    # Brute force + successful login.
    maria = next(e for e in employees if e["user"] == "maria.bondarenko")
    attack_ip = "203.0.113.45"
    attack_start = datetime(2026, 5, 15, 9, 30, tzinfo=timezone.utc)
    for i in range(7):
        events.append(event(f"EVT-{counter:05d}", attack_start + timedelta(minutes=i), "windows", "authentication", "start", "login", "failure", maria, source_ip=attack_ip, host="WS-HR-01", severity="medium", message="Невдала спроба входу")); counter += 1
    events.append(event(f"EVT-{counter:05d}", attack_start + timedelta(minutes=8), "windows", "authentication", "start", "login", "success", maria, source_ip=attack_ip, host="WS-HR-01", severity="critical", message="Успішний вхід після серії невдалих спроб")); counter += 1
    events.append(event(f"EVT-{counter:05d}", attack_start + timedelta(minutes=11), "file_server", "access", "info", "read", "success", maria, source_ip=attack_ip, host="SRV-FILE-01", file_path="/hr/personal_data/employees_personal_data.xlsx", severity="critical", message="Доступ до персональних даних працівників")); counter += 1

    # Lateral movement.
    dmytro = next(e for e in employees if e["user"] == "dmytro.romaniuk")
    lm_time = datetime(2026, 5, 19, 14, 0, tzinfo=timezone.utc)
    for idx, host in enumerate(["WS-FIN-01", "SRV-FILE-01", "SRV-APP-01", "SRV-LOG-01"]):
        events.append(event(f"EVT-{counter:05d}", lm_time + timedelta(minutes=idx*4), "network", "network", "connection", "connect", "allowed", dmytro, source_ip="10.10.1.71", destination_ip=f"10.10.2.{20+idx}", host=host, severity="medium", message="Підключення до внутрішнього вузла")); counter += 1

    # Suspicious process.
    serhii = next(e for e in employees if e["user"] == "serhii.lysenko")
    events.append(event(f"EVT-{counter:05d}", datetime(2026, 5, 20, 16, 40, tzinfo=timezone.utc), "windows", "process", "start", "execute", "success", serhii, source_ip="10.10.1.91", host="WS-RISK-01", process="powershell.exe", severity="medium", message="Запуск PowerShell на робочій станції")); counter += 1

    return sorted(events, key=lambda x: x["timestamp"])


def main():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    events = generate_events()
    with RAW_EVENTS_PATH.open("w", encoding="utf-8") as file:
        for record in events:
            file.write(json.dumps(record, ensure_ascii=False) + "\n")
    print(f"Generated {len(events)} events: {RAW_EVENTS_PATH}")


if __name__ == "__main__":
    main()
