import json
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import List, Dict

from app.config import DATA_DIR, load_employees_config, load_settings
from app.kafka_client import produce_jsonl_to_kafka


def _employee(user: str) -> Dict:
    for emp in load_employees_config().get("employees", []):
        if emp["user"] == user:
            return emp
    raise ValueError(f"Unknown employee: {user}")


def build_event(event_id: str, employee: Dict, category: str, action: str, outcome: str,
                source: str = "windows", event_type: str = "event", source_ip: str = None,
                host: str = None, file_path: str = None, process: str = None, severity: str = "low",
                message: str = "", timestamp=None):
    ts = timestamp or datetime.now(timezone.utc)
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
        "destination_ip": None,
        "host": host or employee.get("usual_hosts", [None])[0],
        "process": process,
        "asset": file_path,
        "file_path": file_path,
        "resource_type": "file" if file_path else None,
        "severity": severity,
        "message": message,
    }


def write_and_send(events: List[Dict], filename: str):
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    path = DATA_DIR / filename
    with path.open("w", encoding="utf-8") as f:
        for event in events:
            f.write(json.dumps(event, ensure_ascii=False) + "\n")
    kafka = load_settings()["kafka"]
    delivered = produce_jsonl_to_kafka(kafka["bootstrap_servers"], kafka["raw_topic"], path)
    print(f"Created {path}")
    print(f"Sent {delivered} event(s) to Kafka topic: {kafka['raw_topic']}")
