from datetime import datetime, timezone, timedelta
from app.demo_events import _employee, build_event, write_and_send

emp = _employee("maria.bondarenko")
now = datetime.now(timezone.utc)
attack_ip = "203.0.113.99"
events = []
for i in range(6):
    events.append(build_event(f"EVT-REALTIME-BRUTE-{i+1:03d}", emp, "authentication", "login", "failure", source="windows", event_type="start", source_ip=attack_ip, host="WS-HR-01", severity="medium", message="Демонстраційна невдала спроба входу", timestamp=now + timedelta(minutes=i)))
events.append(build_event("EVT-REALTIME-BRUTE-SUCCESS-001", emp, "authentication", "login", "success", source="windows", event_type="start", source_ip=attack_ip, host="WS-HR-01", severity="critical", message="Успішний вхід після серії невдалих спроб", timestamp=now + timedelta(minutes=7)))
write_and_send(events, "realtime_bruteforce_incident.jsonl")
