import pandas as pd
from app.config import load_employees_config


def _critical_files():
    return set(load_employees_config().get("critical_files", []))


def build_behavior_features(events: pd.DataFrame) -> pd.DataFrame:
    if events.empty:
        return pd.DataFrame()

    critical_files = _critical_files()
    df = events.copy()
    df["is_failed_login"] = ((df["event_category"] == "authentication") & (df["action"] == "login") & (df["outcome"] == "failure")).astype(int)
    df["is_success_login"] = ((df["event_category"] == "authentication") & (df["action"] == "login") & (df["outcome"] == "success")).astype(int)
    df["is_critical_asset_access"] = ((df["event_category"] == "access") & ((df["asset"].isin(critical_files)) | (df["file_path"].isin(critical_files)))).astype(int)
    df["is_unusual_ip"] = 0

    profiles = {e["user"]: set(e.get("expected_ips", [])) for e in load_employees_config().get("employees", [])}
    for idx, row in df.iterrows():
        expected = profiles.get(row.get("user"), set())
        if row.get("event_category") == "authentication" and row.get("outcome") == "success" and expected and row.get("source_ip") not in expected:
            df.loc[idx, "is_unusual_ip"] = 1

    grouped = df.groupby(["user", "full_name", "department"], dropna=False).agg(
        total_events=("event_id", "count"),
        failed_logins=("is_failed_login", "sum"),
        success_logins=("is_success_login", "sum"),
        unique_source_ips=("source_ip", pd.Series.nunique),
        unique_hosts=("host", pd.Series.nunique),
        unique_assets=("asset", pd.Series.nunique),
        critical_asset_accesses=("is_critical_asset_access", "sum"),
        unusual_ip_logins=("is_unusual_ip", "sum"),
    ).reset_index()

    grouped = grouped[grouped["user"].notna()]
    return grouped
