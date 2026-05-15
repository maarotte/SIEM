import os
os.environ.setdefault("OPENBLAS_NUM_THREADS", "1")
os.environ.setdefault("OMP_NUM_THREADS", "1")
os.environ.setdefault("MKL_NUM_THREADS", "1")
os.environ.setdefault("NUMEXPR_NUM_THREADS", "1")

import pandas as pd
from sklearn.ensemble import IsolationForest


FEATURE_COLUMNS = [
    "total_events", "failed_logins", "success_logins", "unique_source_ips",
    "unique_hosts", "unique_assets", "critical_asset_accesses", "unusual_ip_logins",
]


def detect_anomalies(features: pd.DataFrame) -> pd.DataFrame:
    if features.empty or len(features) < 3:
        result = features.copy()
        result["anomaly_score"] = 0.0
        result["anomaly_label"] = 1
        result["is_anomaly"] = False
        return result

    for col in FEATURE_COLUMNS:
        if col not in features.columns:
            features[col] = 0
    X = features[FEATURE_COLUMNS].fillna(0)

    model = IsolationForest(n_estimators=50, contamination=0.15, random_state=42, n_jobs=1)
    model.fit(X)

    result = features.copy()
    result["anomaly_score"] = model.decision_function(X)
    result["anomaly_label"] = model.predict(X)
    result["is_anomaly"] = result["anomaly_label"] == -1
    return result.sort_values("anomaly_score")
