from typing import Tuple, Any

import networkx as nx
import pandas as pd


def _node_id(node_type: str, value: Any) -> str:
    return f"{node_type}:{value}"


def _add_node(graph: nx.DiGraph, node_type: str, value: Any):
    if pd.isna(value) or value in (None, ""):
        return None
    node = _node_id(node_type, value)
    graph.add_node(node, label=str(value), type=node_type)
    return node


def _add_edge(graph: nx.DiGraph, source: str, target: str, relation: str, event_id: str):
    if not source or not target:
        return
    if graph.has_edge(source, target):
        graph[source][target]["weight"] += 1
        graph[source][target]["events"].append(str(event_id))
    else:
        graph.add_edge(source, target, relation=relation, weight=1, events=[str(event_id)])


def build_security_graph(events: pd.DataFrame, alerts: pd.DataFrame, anomalies: pd.DataFrame) -> nx.DiGraph:
    graph = nx.DiGraph()

    for _, row in events.iterrows():
        employee_label = row.get("full_name") or row.get("user")
        user = _add_node(graph, "employee", employee_label)
        account = _add_node(graph, "account", row.get("user"))
        department = _add_node(graph, "department", row.get("department"))
        source_ip = _add_node(graph, "ip", row.get("source_ip"))
        destination_ip = _add_node(graph, "ip", row.get("destination_ip"))
        host = _add_node(graph, "host", row.get("host"))
        process = _add_node(graph, "process", row.get("process"))
        file_node = _add_node(graph, "file", row.get("file_path") or row.get("asset"))
        event = _add_node(graph, "event", row.get("event_id"))

        if user:
            graph.nodes[user]["user"] = row.get("user")
            graph.nodes[user]["department"] = row.get("department")
        if event:
            graph.nodes[event]["event_category"] = row.get("event_category")
            graph.nodes[event]["action"] = row.get("action")
            graph.nodes[event]["outcome"] = row.get("outcome")
            graph.nodes[event]["severity"] = row.get("severity")

        _add_edge(graph, department, user, "HAS_EMPLOYEE", row.get("event_id"))
        _add_edge(graph, user, account, "USES_ACCOUNT", row.get("event_id"))
        _add_edge(graph, source_ip, user, "AUTHENTICATED_FROM", row.get("event_id"))
        _add_edge(graph, user, host, "WORKED_ON", row.get("event_id"))
        _add_edge(graph, user, process, "EXECUTED", row.get("event_id"))
        _add_edge(graph, process, host, "RUNS_ON", row.get("event_id"))
        _add_edge(graph, user, file_node, "ACCESSED_FILE", row.get("event_id"))
        _add_edge(graph, source_ip, destination_ip, "CONNECTED_TO", row.get("event_id"))
        _add_edge(graph, host, event, "GENERATED", row.get("event_id"))

    if alerts is not None and not alerts.empty:
        for _, row in alerts.iterrows():
            alert = _add_node(graph, "alert", row.get("alert_id"))
            user = _add_node(graph, "employee", row.get("full_name") or row.get("user"))
            source_ip = _add_node(graph, "ip", row.get("source_ip"))
            host = _add_node(graph, "host", row.get("host"))
            file_node = _add_node(graph, "file", row.get("file_path") or row.get("asset"))
            if alert:
                graph.nodes[alert]["alert_type"] = row.get("alert_type")
                graph.nodes[alert]["severity"] = row.get("severity")
                graph.nodes[alert]["description"] = row.get("description")
            for node in [user, source_ip, host, file_node]:
                _add_edge(graph, node, alert, "TRIGGERED_ALERT", row.get("alert_id"))

    if anomalies is not None and not anomalies.empty and "is_anomaly" in anomalies.columns:
        anomalous_users = anomalies[anomalies["is_anomaly"] == True]
        for _, row in anomalous_users.iterrows():
            anomaly = _add_node(graph, "anomaly", f"anomaly_{row.get('full_name') or row.get('user')}")
            user = _add_node(graph, "employee", row.get("full_name") or row.get("user"))
            if anomaly:
                graph.nodes[anomaly]["anomaly_score"] = float(row.get("anomaly_score", 0))
                graph.nodes[anomaly]["severity"] = "critical"
            _add_edge(graph, user, anomaly, "HAS_ANOMALY", f"anomaly_{row.get('user')}")
    return graph


def export_graph_tables(graph: nx.DiGraph) -> Tuple[pd.DataFrame, pd.DataFrame]:
    nodes = []
    for node_id, attrs in graph.nodes(data=True):
        nodes.append({
            "node_id": node_id,
            "label": attrs.get("label", node_id),
            "type": attrs.get("type", "unknown"),
            "user": attrs.get("user", ""),
            "department": attrs.get("department", ""),
            "severity": attrs.get("severity", ""),
            "description": attrs.get("description", ""),
            "alert_type": attrs.get("alert_type", ""),
        })
    edges = []
    for source, target, attrs in graph.edges(data=True):
        edges.append({
            "edge_id": f"{source}->{target}:{attrs.get('relation', '')}",
            "source": source,
            "target": target,
            "relation": attrs.get("relation", ""),
            "weight": attrs.get("weight", 1),
            "events": ",".join(attrs.get("events", [])),
        })
    return pd.DataFrame(nodes), pd.DataFrame(edges)
