import pandas as pd
import networkx as nx
import plotly.graph_objects as go
import streamlit as st

from app.config import load_settings, load_employees_config
from app.elastic_store import get_es_client, read_index


st.set_page_config(page_title="CyberGraph SIEM Kafka + Elasticsearch", page_icon="🛡️", layout="wide")


@st.cache_data(ttl=5)
def load_from_elasticsearch():
    settings = load_settings()
    elastic = settings["elasticsearch"]
    client = get_es_client(elastic["url"])
    indices = elastic["indices"]
    if not client.ping():
        return {}, "Elasticsearch is not available"
    return {
        "events": read_index(client, indices["events"]),
        "alerts": read_index(client, indices["alerts"]),
        "anomalies": read_index(client, indices["anomalies"]),
        "nodes": read_index(client, indices["nodes"]),
        "edges": read_index(client, indices["edges"]),
    }, None


def severity_rank(severity):
    return {"low": 1, "medium": 2, "high": 3, "critical": 4}.get(str(severity).lower(), 0)


def severity_color(severity):
    sev = str(severity).lower()
    if sev == "critical":
        return "#ff4b4b"
    if sev == "high":
        return "#ff8c00"
    if sev == "medium":
        return "#ffd166"
    return "#7cc576"


def style_critical_rows(df: pd.DataFrame):
    def row_style(row):
        sev = str(row.get("severity", "")).lower()
        if sev == "critical":
            return ["background-color: #ffe1e1; color: #7a0000; font-weight: 700"] * len(row)
        if sev == "high":
            return ["background-color: #fff0d6; color: #6b3b00"] * len(row)
        return [""] * len(row)
    return df.style.apply(row_style, axis=1)


def prepare_events(events: pd.DataFrame) -> pd.DataFrame:
    events = events.copy()
    if "timestamp" in events.columns:
        events["timestamp"] = pd.to_datetime(events["timestamp"], utc=True, errors="coerce")
        events["date"] = events["timestamp"].dt.date
        events["weekday"] = events["timestamp"].dt.day_name()
    return events


def filter_events(events: pd.DataFrame, date_range, employee, category):
    filtered = events.copy()
    if date_range and len(date_range) == 2:
        start, end = date_range
        filtered = filtered[(filtered["date"] >= start) & (filtered["date"] <= end)]
    if employee != "Усі працівники" and "full_name" in filtered.columns:
        filtered = filtered[filtered["full_name"] == employee]
    if category != "Усі категорії" and "event_category" in filtered.columns:
        filtered = filtered[filtered["event_category"] == category]
    return filtered


def filter_alerts(alerts: pd.DataFrame, filtered_events: pd.DataFrame):
    if alerts.empty or filtered_events.empty or "related_events" not in alerts.columns:
        return alerts
    event_ids = set(filtered_events["event_id"].astype(str))
    def has_related(value):
        related = {x.strip() for x in str(value).split(",") if x.strip()}
        return bool(related & event_ids)
    return alerts[alerts["related_events"].apply(has_related)].copy()


def build_plotly_graph(nodes_df, edges_df, title="Граф зв'язків між сутностями інформаційної системи"):
    graph = nx.DiGraph()
    for _, row in nodes_df.iterrows():
        graph.add_node(row["node_id"], label=row.get("label", row["node_id"]), type=row.get("type", "unknown"), severity=row.get("severity", ""))
    for _, row in edges_df.iterrows():
        graph.add_edge(row["source"], row["target"], relation=row.get("relation", ""), weight=row.get("weight", 1), events=row.get("events", ""))
    if graph.number_of_nodes() == 0:
        return go.Figure()
    pos = nx.spring_layout(graph, seed=42, k=0.9)

    edge_x, edge_y, edge_text = [], [], []
    for source, target, data in graph.edges(data=True):
        x0, y0 = pos[source]
        x1, y1 = pos[target]
        edge_x += [x0, x1, None]
        edge_y += [y0, y1, None]
        edge_text.append(data.get("relation", ""))

    edge_trace = go.Scatter(x=edge_x, y=edge_y, line=dict(width=0.8, color="#9eb3c7"), hoverinfo="none", mode="lines")

    color_map = {
        "employee": "#2f80ed", "account": "#56ccf2", "department": "#9b51e0",
        "ip": "#27ae60", "host": "#f2c94c", "file": "#f2994a", "process": "#bb6bd9",
        "alert": "#eb5757", "anomaly": "#d00000", "event": "#bdbdbd"
    }
    node_x, node_y, node_text, node_size, node_color, node_labels = [], [], [], [], [], []
    for node, data in graph.nodes(data=True):
        x, y = pos[node]
        label = str(data.get("label", node))
        ntype = str(data.get("type", "unknown"))
        node_x.append(x); node_y.append(y)
        node_labels.append(label if len(label) < 28 else label[:25] + "...")
        node_text.append(f"{ntype}: {label}<br>severity: {data.get('severity','')}")
        node_size.append(13 + min(graph.degree(node) * 2, 25))
        node_color.append(severity_color(data.get("severity")) if str(data.get("severity", "")).lower() in ["critical", "high"] else color_map.get(ntype, "#828282"))

    node_trace = go.Scatter(
        x=node_x, y=node_y, mode="markers+text", text=node_labels, textposition="top center",
        hovertext=node_text, hoverinfo="text",
        marker=dict(size=node_size, color=node_color, line=dict(width=1, color="#333")),
    )
    fig = go.Figure(data=[edge_trace, node_trace])
    fig.update_layout(title=title, showlegend=False, hovermode="closest", margin=dict(b=20, l=5, r=5, t=40), xaxis=dict(showgrid=False, zeroline=False, showticklabels=False), yaxis=dict(showgrid=False, zeroline=False, showticklabels=False), height=720)
    return fig


def employee_resource_graph(events: pd.DataFrame, employee: str):
    emp_events = events[(events["full_name"] == employee) & (events["event_category"].isin(["access", "authentication", "process", "network"]))].copy()
    nodes = []
    edges = []
    if emp_events.empty:
        return pd.DataFrame(), pd.DataFrame()
    employee_node = f"employee:{employee}"
    nodes.append({"node_id": employee_node, "label": employee, "type": "employee", "severity": "", "description": "", "alert_type": ""})
    seen = {employee_node}
    for _, row in emp_events.iterrows():
        for ntype, value, relation in [
            ("ip", row.get("source_ip"), "AUTHENTICATED_FROM"),
            ("host", row.get("host"), "WORKED_ON"),
            ("file", row.get("file_path") or row.get("asset"), "ACCESSED_FILE"),
            ("process", row.get("process"), "EXECUTED"),
        ]:
            if pd.isna(value) or value in (None, ""):
                continue
            node_id = f"{ntype}:{value}"
            if node_id not in seen:
                seen.add(node_id)
                nodes.append({"node_id": node_id, "label": str(value), "type": ntype, "severity": row.get("severity", ""), "description": "", "alert_type": ""})
            edges.append({"edge_id": f"{employee_node}->{node_id}:{relation}", "source": employee_node, "target": node_id, "relation": relation, "weight": 1, "events": row.get("event_id", "")})
    return pd.DataFrame(nodes), pd.DataFrame(edges)


def main():
    st.title("🛡️ CyberGraph SIEM")
    st.caption("Kafka → Python-аналітика → Elasticsearch → графовий дашборд")
    st.info("Версія для дипломної демонстрації: працівники підприємства, фільтр за датами, критичні файли, підсвічування critical/high, графи зв'язків і окремий граф працівника.")

    data, error = load_from_elasticsearch()
    if error:
        st.error(error)
        st.info("Запусти: docker compose up -d → python 01_create_topics.py → python generate_sample_data.py → python 02_produce_events.py → python 03_consume_analyze_index.py")
        return

    events = prepare_events(data["events"])
    alerts = data["alerts"]
    anomalies = data["anomalies"]
    nodes = data["nodes"]
    edges = data["edges"]

    if events.empty:
        st.warning("У Elasticsearch ще немає даних. Виконай скрипти генерації, Kafka producer та consumer/analyzer.")
        return

    st.sidebar.header("Фільтри")
    min_date = events["date"].min()
    max_date = events["date"].max()
    date_range = st.sidebar.date_input("Період подій", value=(min_date, max_date), min_value=min_date, max_value=max_date, format="YYYY-MM-DD")
    employees = ["Усі працівники"] + sorted(events["full_name"].dropna().unique().tolist())
    selected_employee = st.sidebar.selectbox("Працівник", employees)
    categories = ["Усі категорії"] + sorted(events["event_category"].dropna().unique().tolist())
    selected_category = st.sidebar.selectbox("Категорія", categories)

    filtered_events = filter_events(events, date_range, selected_employee, selected_category)
    filtered_alerts = filter_alerts(alerts, filtered_events)

    col1, col2, col3, col4, col5 = st.columns(5)
    col1.metric("Події", len(filtered_events))
    col2.metric("Alerts", len(filtered_alerts))
    col3.metric("Аномальні користувачі", int(anomalies["is_anomaly"].sum()) if not anomalies.empty and "is_anomaly" in anomalies else 0)
    col4.metric("Вершини графа", len(nodes))
    col5.metric("Ребра графа", len(edges))

    tab1, tab2, tab3, tab4, tab5, tab6, tab7 = st.tabs(["Події", "Критичні інциденти", "Сповіщення", "Аномалії", "Граф", "Граф працівника", "Пояснення"])

    with tab1:
        st.subheader("Нормалізовані події")
        columns = [c for c in ["timestamp", "weekday", "full_name", "department", "source_ip", "host", "event_category", "action", "outcome", "file_path", "process", "severity", "message", "event_id"] if c in filtered_events.columns]
        view = filtered_events[columns].sort_values("timestamp", ascending=False)
        st.dataframe(style_critical_rows(view), use_container_width=True, height=520)

    with tab2:
        st.subheader("Критичні та високі інциденти")
        critical_events = filtered_events[filtered_events["severity"].str.lower().isin(["critical", "high"])].copy()
        if critical_events.empty:
            st.success("За обраними фільтрами критичних подій немає.")
        else:
            st.dataframe(style_critical_rows(critical_events[columns].sort_values("timestamp", ascending=False)), use_container_width=True, height=360)
        if not filtered_alerts.empty:
            st.markdown("**Alerts, пов'язані з критичними подіями:**")
            alerts_view = filtered_alerts.copy()
            alerts_view["severity_rank"] = alerts_view["severity"].apply(severity_rank)
            alerts_view = alerts_view.sort_values("severity_rank", ascending=False).drop(columns=["severity_rank"])
            st.dataframe(style_critical_rows(alerts_view), use_container_width=True, height=360)

    with tab3:
        st.subheader("Alerts за правилами кореляції")
        if filtered_alerts.empty:
            st.info("Правила не сформували alerts за обраними фільтрами.")
        else:
            alerts_view = filtered_alerts.copy()
            alerts_view["severity_rank"] = alerts_view["severity"].apply(severity_rank)
            alerts_view = alerts_view.sort_values("severity_rank", ascending=False).drop(columns=["severity_rank"])
            st.dataframe(style_critical_rows(alerts_view), use_container_width=True, height=520)

    with tab4:
        st.subheader("Поведінкова аналітика та Isolation Forest")
        if anomalies.empty:
            st.info("Недостатньо даних для аналізу аномалій.")
        else:
            st.dataframe(style_critical_rows(anomalies), use_container_width=True)
            if "full_name" in anomalies.columns and "anomaly_score" in anomalies.columns:
                chart_df = anomalies.set_index("full_name")["anomaly_score"]
                st.bar_chart(chart_df)

    with tab5:
        st.subheader("Загальний граф інцидентів і зв'язків")
        if nodes.empty or edges.empty:
            st.info("Граф ще не сформовано.")
        else:
            st.plotly_chart(build_plotly_graph(nodes, edges), use_container_width=True)
            with st.expander("Ребра графа"):
                st.dataframe(edges, use_container_width=True)
            with st.expander("Вершини графа"):
                st.dataframe(nodes, use_container_width=True)

    with tab6:
        st.subheader("Граф звернень конкретного працівника до ресурсів")
        employee_options = sorted(events["full_name"].dropna().unique().tolist())
        default_idx = employee_options.index("Олег Олександрович") if "Олег Олександрович" in employee_options else 0
        graph_employee = st.selectbox("Працівник для графа", employee_options, index=default_idx)
        emp_nodes, emp_edges = employee_resource_graph(filtered_events, graph_employee)
        if emp_nodes.empty:
            st.info("За обраний період у працівника немає подій для графа.")
        else:
            st.plotly_chart(build_plotly_graph(emp_nodes, emp_edges, title=f"Граф звернень працівника: {graph_employee}"), use_container_width=True)
            st.dataframe(filtered_events[filtered_events["full_name"] == graph_employee][columns].sort_values("timestamp", ascending=False), use_container_width=True)

    with tab7:
        st.subheader("Пояснення роботи засобу")
        st.markdown("""
        **1. Генерація подій.** `generate_sample_data.py` створює місячний набір подій для 15 працівників підприємства: входи в систему, звернення до файлів, мережеві підключення, процеси та демонстраційні інциденти.

        **2. Kafka.** `02_produce_events.py` передає події в topic `cyber.raw.events`. Окремі скрипти `04_send_normal_event.py`, `05_send_unusual_ip_incident.py`, `06_send_after_hours_incident.py`, `07_send_bruteforce_incident.py` імітують нові події під час демонстрації.

        **3. Аналіз.** `03_consume_analyze_index.py` читає події з Kafka, нормалізує їх, запускає правила кореляції, застосовує Isolation Forest і будує граф зв'язків.

        **4. Результат.** Elasticsearch зберігає нормалізовані події, alerts, аномалії, вершини та ребра графа. Dashboard показує ці результати з фільтрами за датою, працівником і категорією.
        """)


if __name__ == "__main__":
    main()
