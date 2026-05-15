from datetime import datetime, timezone, timedelta
from app.demo_events import _employee, build_event, write_and_send

emp = _employee("oleh.oleksandrovych")
now = datetime.now(timezone.utc)
events = [
    build_event("EVT-REALTIME-NORMAL-LOGIN-001", emp, "authentication", "login", "success", source="windows", event_type="start", source_ip="10.10.1.41", host="WS-CUSTOMS-01", severity="low", message="Звичайний вхід Олега Олександровича зі штатної IP-адреси", timestamp=now),
    build_event("EVT-REALTIME-NORMAL-FILE-001", emp, "access", "read", "success", source="file_server", event_type="info", source_ip="10.10.1.41", host="WS-CUSTOMS-01", file_path="/customs/declarations/may_declarations.xlsx", severity="low", message="Звичайне звернення до робочого файлу", timestamp=now + timedelta(minutes=2)),
]
write_and_send(events, "realtime_normal_event.jsonl")
