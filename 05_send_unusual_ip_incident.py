from datetime import datetime, timezone, timedelta
from app.demo_events import _employee, build_event, write_and_send

emp = _employee("oleh.oleksandrovych")
now = datetime.now(timezone.utc)
events = [
    build_event("EVT-REALTIME-UNUSUAL-IP-001", emp, "authentication", "login", "success", source="windows", event_type="start", source_ip="198.51.100.77", host="WS-CUSTOMS-01", severity="critical", message="Інцидент: вхід Олега Олександровича з нетипової IP-адреси", timestamp=now),
    build_event("EVT-REALTIME-CRITICAL-FILE-001", emp, "access", "read", "success", source="file_server", event_type="info", source_ip="198.51.100.77", host="SRV-FILE-01", file_path="/customs/risk_profiles/internal_risk_profiles.xlsx", severity="critical", message="Інцидент: доступ до критичного файлу з нетипової IP-адреси", timestamp=now + timedelta(minutes=3)),
]
write_and_send(events, "realtime_unusual_ip_incident.jsonl")
