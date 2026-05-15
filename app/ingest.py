import json
from pathlib import Path
from typing import Dict, Any, List

import pandas as pd


NORMALIZED_COLUMNS = [
    "event_id", "timestamp", "source", "event_category", "event_type",
    "action", "outcome", "employee_id", "user", "full_name", "department",
    "role", "source_ip", "destination_ip", "host", "process", "asset",
    "file_path", "resource_type", "severity", "message",
]


def load_jsonl(path: Path) -> pd.DataFrame:
    if not path.exists():
        raise FileNotFoundError(f"File not found: {path}")

    records: List[Dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as file:
        for line_number, line in enumerate(file, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError as exc:
                raise ValueError(f"Invalid JSON at line {line_number}: {exc}") from exc
    return pd.DataFrame(records)


def normalize_event(row: Dict[str, Any]) -> Dict[str, Any]:
    file_path = row.get("file_path") or row.get("file") or row.get("resource") or row.get("asset")
    asset = row.get("asset") or file_path
    return {
        "event_id": row.get("event_id") or row.get("id"),
        "timestamp": row.get("timestamp") or row.get("@timestamp"),
        "source": row.get("source", "unknown"),
        "event_category": row.get("event_category") or row.get("category") or "unknown",
        "event_type": row.get("event_type") or row.get("type") or "event",
        "action": row.get("action", "unknown"),
        "outcome": row.get("outcome", "unknown"),
        "employee_id": row.get("employee_id"),
        "user": row.get("user") or row.get("user_name"),
        "full_name": row.get("full_name") or row.get("name"),
        "department": row.get("department"),
        "role": row.get("role"),
        "source_ip": row.get("source_ip") or row.get("src_ip"),
        "destination_ip": row.get("destination_ip") or row.get("dst_ip"),
        "host": row.get("host") or row.get("host_name"),
        "process": row.get("process"),
        "asset": asset,
        "file_path": file_path,
        "resource_type": row.get("resource_type") or ("file" if file_path else None),
        "severity": row.get("severity", "low"),
        "message": row.get("message", ""),
    }


def normalize_events(raw_df: pd.DataFrame) -> pd.DataFrame:
    if raw_df.empty:
        return pd.DataFrame(columns=NORMALIZED_COLUMNS)

    normalized = [normalize_event(record) for record in raw_df.to_dict(orient="records")]
    df = pd.DataFrame(normalized)

    for column in NORMALIZED_COLUMNS:
        if column not in df.columns:
            df[column] = None

    df = df[NORMALIZED_COLUMNS]
    df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True, errors="coerce")
    df = df.dropna(subset=["timestamp"])
    df = df.drop_duplicates(subset=["event_id"], keep="last")
    df = df.sort_values("timestamp").reset_index(drop=True)
    return df
