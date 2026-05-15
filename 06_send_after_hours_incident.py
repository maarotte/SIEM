from datetime import datetime, timezone, timedelta
from app.demo_events import _employee, build_event, write_and_send

emp = _employee("olena.melnyk")
now = datetime.now(timezone.utc).replace(hour=21, minute=15, second=0, microsecond=0)
events = [
    build_event("EVT-REALTIME-AFTER-HOURS-001", emp, "authentication", "login", "success", source="windows", event_type="start", source_ip="10.10.1.21", host="WS-FIN-01", severity="high", message="Вхід у вечірній час", timestamp=now),
    build_event("EVT-REALTIME-PAYROLL-FILE-001", emp, "access", "read", "success", source="file_server", event_type="info", source_ip="10.10.1.21", host="SRV-FILE-01", file_path="/finance/payroll/salary_register.xlsx", severity="critical", message="Доступ до критичного зарплатного файлу у вечірній час", timestamp=now + timedelta(minutes=4)),
]
write_and_send(events, "realtime_after_hours_incident.jsonl")
