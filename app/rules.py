import hashlib
from typing import Dict, List, Any

import pandas as pd

from app.config import load_employees_config


def _stable_alert_id(alert_type: str, related_events: List[str]) -> str:
    raw = alert_type + "|" + "|".join(sorted(map(str, related_events)))
    return "ALERT-" + hashlib.sha1(raw.encode("utf-8")).hexdigest()[:10].upper()


def _alert(alert_type: str, severity: str, description: str, related_events: List[str],
           user=None, full_name=None, department=None, source_ip=None, host=None, asset=None, file_path=None) -> Dict[str, Any]:
    return {
        "alert_id": _stable_alert_id(alert_type, related_events),
        "alert_type": alert_type,
        "severity": severity,
        "description": description,
        "related_events": ",".join(map(str, related_events)),
        "user": user,
        "full_name": full_name,
        "department": department,
        "source_ip": source_ip,
        "host": host,
        "asset": asset,
        "file_path": file_path,
    }


def _employee_profiles():
    cfg = load_employees_config()
    return {e["user"]: e for e in cfg.get("employees", [])}


def detect_brute_force(events: pd.DataFrame, config: Dict[str, Any]) -> List[Dict[str, Any]]:
    if not config.get("enabled", True):
        return []
    auth = events[(events["event_category"] == "authentication") & (events["action"] == "login") & (events["outcome"] == "failure")].copy()
    if auth.empty:
        return []
    window = pd.Timedelta(minutes=config.get("window_minutes", 10))
    min_failed = config.get("min_failed_logins", 5)
    alerts = []
    for (source_ip, user), group in auth.groupby(["source_ip", "user"], dropna=False):
        group = group.sort_values("timestamp")
        for start_time in list(group["timestamp"]):
            window_group = group[(group["timestamp"] >= start_time) & (group["timestamp"] <= start_time + window)]
            if len(window_group) >= min_failed:
                first = window_group.iloc[0]
                related = window_group["event_id"].astype(str).tolist()
                alerts.append(_alert("brute_force", config.get("severity", "high"),
                    f"Виявлено {len(window_group)} невдалих спроб входу користувача {first.get('full_name') or user} з IP {source_ip} у межах {config.get('window_minutes', 10)} хв.",
                    related, user=user, full_name=first.get("full_name"), department=first.get("department"), source_ip=source_ip, host=first.get("host")))
                break
    return alerts


def detect_success_after_failures(events: pd.DataFrame, config: Dict[str, Any]) -> List[Dict[str, Any]]:
    if not config.get("enabled", True):
        return []
    auth = events[(events["event_category"] == "authentication") & (events["action"] == "login")].copy()
    if auth.empty:
        return []
    window = pd.Timedelta(minutes=config.get("window_minutes", 15))
    min_failed = config.get("min_failed_logins", 4)
    alerts = []
    successes = auth[auth["outcome"] == "success"]
    failures = auth[auth["outcome"] == "failure"]
    for _, success in successes.iterrows():
        related_failures = failures[(failures["timestamp"] >= success["timestamp"] - window) & (failures["timestamp"] < success["timestamp"]) & (failures["user"] == success["user"]) & (failures["source_ip"] == success["source_ip"])]
        if len(related_failures) >= min_failed:
            related = related_failures["event_id"].astype(str).tolist() + [str(success["event_id"])]
            alerts.append(_alert("successful_login_after_failures", config.get("severity", "critical"),
                f"Успішний вхід користувача {success.get('full_name') or success['user']} з IP {success['source_ip']} після {len(related_failures)} невдалих спроб.",
                related, user=success["user"], full_name=success.get("full_name"), department=success.get("department"), source_ip=success["source_ip"], host=success["host"]))
    return alerts


def detect_lateral_movement(events: pd.DataFrame, config: Dict[str, Any]) -> List[Dict[str, Any]]:
    if not config.get("enabled", True):
        return []
    access = events[(events["event_category"].isin(["network", "authentication", "access"])) & (events["outcome"].isin(["success", "allowed"]))].copy()
    if access.empty:
        return []
    window = pd.Timedelta(minutes=config.get("window_minutes", 20))
    min_hosts = config.get("min_unique_hosts", 3)
    alerts = []
    for user, group in access.groupby("user", dropna=False):
        if pd.isna(user):
            continue
        group = group.dropna(subset=["host"]).sort_values("timestamp")
        for start_time in list(group["timestamp"]):
            window_group = group[(group["timestamp"] >= start_time) & (group["timestamp"] <= start_time + window)]
            unique_hosts = sorted(set(window_group["host"].dropna()))
            if len(unique_hosts) >= min_hosts:
                first = window_group.iloc[0]
                related = window_group["event_id"].astype(str).tolist()
                alerts.append(_alert("lateral_movement", config.get("severity", "high"),
                    f"Користувач {first.get('full_name') or user} взаємодіяв із {len(unique_hosts)} хостами у межах {config.get('window_minutes', 20)} хв.: {', '.join(unique_hosts)}.",
                    related, user=user, full_name=first.get("full_name"), department=first.get("department")))
                break
    return alerts


def detect_critical_asset_access(events: pd.DataFrame, config: Dict[str, Any]) -> List[Dict[str, Any]]:
    if not config.get("enabled", True):
        return []
    critical_assets = set(config.get("critical_assets", []))
    access = events[(events["event_category"] == "access") & (events["outcome"].isin(["success", "allowed"])) & ((events["asset"].isin(critical_assets)) | (events["file_path"].isin(critical_assets)))].copy()
    alerts = []
    for _, row in access.iterrows():
        file_path = row.get("file_path") or row.get("asset")
        alerts.append(_alert("critical_asset_access", config.get("severity", "high"),
            f"Доступ користувача {row.get('full_name') or row['user']} до критичного файлу {file_path}.",
            [str(row["event_id"])], user=row["user"], full_name=row.get("full_name"), department=row.get("department"), source_ip=row["source_ip"], host=row["host"], asset=row.get("asset"), file_path=file_path))
    return alerts


def detect_suspicious_process(events: pd.DataFrame, config: Dict[str, Any]) -> List[Dict[str, Any]]:
    if not config.get("enabled", True):
        return []
    suspicious = set(config.get("processes", []))
    rows = events[(events["event_category"] == "process") & (events["process"].isin(suspicious))].copy()
    alerts = []
    for _, row in rows.iterrows():
        alerts.append(_alert("suspicious_process", config.get("severity", "medium"),
            f"Запуск потенційно ризикового процесу {row['process']} користувачем {row.get('full_name') or row['user']} на хості {row['host']}.",
            [str(row["event_id"])], user=row["user"], full_name=row.get("full_name"), department=row.get("department"), source_ip=row["source_ip"], host=row["host"]))
    return alerts


def detect_unusual_ip_login(events: pd.DataFrame, config: Dict[str, Any]) -> List[Dict[str, Any]]:
    if not config.get("enabled", True):
        return []
    profiles = _employee_profiles()
    auth = events[(events["event_category"] == "authentication") & (events["action"] == "login") & (events["outcome"] == "success")].copy()
    alerts = []
    for _, row in auth.iterrows():
        profile = profiles.get(row.get("user"))
        expected = set(profile.get("expected_ips", [])) if profile else set()
        if expected and row.get("source_ip") not in expected:
            alerts.append(_alert("unusual_ip_login", config.get("severity", "critical"),
                f"Користувач {row.get('full_name') or row['user']} увійшов з нетипової IP-адреси {row.get('source_ip')}. Очікувані IP: {', '.join(sorted(expected))}.",
                [str(row["event_id"])], user=row["user"], full_name=row.get("full_name"), department=row.get("department"), source_ip=row.get("source_ip"), host=row.get("host")))
    return alerts


def detect_after_hours_access(events: pd.DataFrame, config: Dict[str, Any]) -> List[Dict[str, Any]]:
    if not config.get("enabled", True):
        return []
    start_hour = int(config.get("start_hour", 19))
    end_hour = int(config.get("end_hour", 7))
    access = events[(events["event_category"].isin(["access", "authentication", "process"])) & (events["outcome"].isin(["success", "allowed"]))].copy()
    alerts = []
    for _, row in access.iterrows():
        hour = row["timestamp"].hour
        is_after = hour >= start_hour or hour < end_hour
        if is_after and str(row.get("severity", "low")).lower() in ["high", "critical"]:
            alerts.append(_alert("after_hours_access", config.get("severity", "high"),
                f"Подія високого ризику поза робочим часом: {row.get('full_name') or row.get('user')} о {row['timestamp'].strftime('%H:%M')} UTC.",
                [str(row["event_id"])], user=row.get("user"), full_name=row.get("full_name"), department=row.get("department"), source_ip=row.get("source_ip"), host=row.get("host"), asset=row.get("asset"), file_path=row.get("file_path")))
    return alerts


def run_correlation_rules(events: pd.DataFrame, rules_config: Dict[str, Any]) -> pd.DataFrame:
    alerts = []
    alerts.extend(detect_brute_force(events, rules_config.get("brute_force", {})))
    alerts.extend(detect_success_after_failures(events, rules_config.get("successful_login_after_failures", {})))
    alerts.extend(detect_lateral_movement(events, rules_config.get("lateral_movement", {})))
    alerts.extend(detect_critical_asset_access(events, rules_config.get("critical_asset_access", {})))
    alerts.extend(detect_suspicious_process(events, rules_config.get("suspicious_process", {})))
    alerts.extend(detect_unusual_ip_login(events, rules_config.get("unusual_ip_login", {})))
    alerts.extend(detect_after_hours_access(events, rules_config.get("after_hours_access", {})))

    df = pd.DataFrame(alerts)
    if df.empty:
        df = pd.DataFrame(columns=["alert_id", "alert_type", "severity", "description", "related_events", "user", "full_name", "department", "source_ip", "host", "asset", "file_path"])
    df = df.drop_duplicates(subset=["alert_id"], keep="last").reset_index(drop=True)
    return df
