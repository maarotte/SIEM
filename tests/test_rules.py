import pandas as pd

from app.rules import detect_brute_force


def test_detect_brute_force():
    base = pd.Timestamp("2026-05-01T10:00:00Z")
    events = pd.DataFrame([
        {
            "event_id": f"EVT-{i}",
            "timestamp": base + pd.Timedelta(minutes=i),
            "event_category": "authentication",
            "action": "login",
            "outcome": "failure",
            "source_ip": "203.0.113.45",
            "user": "test_user",
        }
        for i in range(5)
    ])

    alerts = detect_brute_force(events, {
        "enabled": True,
        "window_minutes": 10,
        "min_failed_logins": 5,
        "severity": "high",
    })

    assert len(alerts) == 1
    assert alerts[0]["alert_type"] == "brute_force"
