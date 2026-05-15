from typing import Dict, List, Any

import pandas as pd

from app.config import (
    OUTPUT_DIR,
    NORMALIZED_EVENTS_PATH,
    ALERTS_PATH,
    ANOMALIES_PATH,
    GRAPH_NODES_PATH,
    GRAPH_EDGES_PATH,
)
from app.ingest import normalize_events
from app.rules import run_correlation_rules
from app.features import build_behavior_features
from app.ml import detect_anomalies
from app.graph_builder import build_security_graph, export_graph_tables
from app.elastic_store import index_pipeline_results


def run_analysis(raw_events: List[Dict[str, Any]], rules_config: Dict[str, Any]):
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    raw_df = pd.DataFrame(raw_events)
    events = normalize_events(raw_df)

    alerts = run_correlation_rules(events, rules_config)
    features = build_behavior_features(events)
    anomalies = detect_anomalies(features)

    graph = build_security_graph(events, alerts, anomalies)
    nodes, edges = export_graph_tables(graph)

    events.to_csv(NORMALIZED_EVENTS_PATH, index=False, encoding="utf-8-sig")
    alerts.to_csv(ALERTS_PATH, index=False, encoding="utf-8-sig")
    anomalies.to_csv(ANOMALIES_PATH, index=False, encoding="utf-8-sig")
    nodes.to_csv(GRAPH_NODES_PATH, index=False, encoding="utf-8-sig")
    edges.to_csv(GRAPH_EDGES_PATH, index=False, encoding="utf-8-sig")

    return events, alerts, anomalies, nodes, edges


def run_analysis_and_index(
    raw_events: List[Dict[str, Any]],
    rules_config: Dict[str, Any],
    es_url: str,
    indices: Dict[str, str],
):
    events, alerts, anomalies, nodes, edges = run_analysis(raw_events, rules_config)

    indexed = index_pipeline_results(
        es_url=es_url,
        indices=indices,
        events=events,
        alerts=alerts,
        anomalies=anomalies,
        nodes=nodes,
        edges=edges,
        reset=True,
    )

    return {
        "events": len(events),
        "alerts": len(alerts),
        "anomalies": int(anomalies["is_anomaly"].sum()) if not anomalies.empty else 0,
        "graph_nodes": len(nodes),
        "graph_edges": len(edges),
        "indexed": indexed,
    }
