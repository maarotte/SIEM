from typing import Dict, Any

import pandas as pd
from elasticsearch import Elasticsearch, helpers


def get_es_client(url: str) -> Elasticsearch:
    return Elasticsearch(url)


def wait_for_elasticsearch(client: Elasticsearch, timeout: int = 30) -> bool:
    try:
        return client.ping()
    except Exception:
        return False


def reset_index(client: Elasticsearch, index_name: str) -> None:
    if client.indices.exists(index=index_name):
        client.indices.delete(index=index_name)
    client.indices.create(index=index_name)


def dataframe_to_docs(df: pd.DataFrame, id_column: str = None):
    for _, row in df.iterrows():
        doc = row.to_dict()
        # Convert pandas timestamps to ISO strings for Elasticsearch JSON serialization
        for key, value in list(doc.items()):
            if hasattr(value, "isoformat"):
                doc[key] = value.isoformat()
            elif pd.isna(value):
                doc[key] = None

        if id_column and id_column in doc and doc[id_column]:
            yield {"_id": str(doc[id_column]), "_source": doc}
        else:
            yield {"_source": doc}


def index_dataframe(client: Elasticsearch, index_name: str, df: pd.DataFrame, id_column: str = None) -> int:
    if df is None or df.empty:
        return 0

    actions = []
    for item in dataframe_to_docs(df, id_column=id_column):
        item["_index"] = index_name
        actions.append(item)

    helpers.bulk(client, actions)
    client.indices.refresh(index=index_name)
    return len(actions)


def read_index(client: Elasticsearch, index_name: str, size: int = 10000) -> pd.DataFrame:
    if not client.indices.exists(index=index_name):
        return pd.DataFrame()

    response = client.search(index=index_name, query={"match_all": {}}, size=size)
    hits = response.get("hits", {}).get("hits", [])
    records = [hit.get("_source", {}) for hit in hits]
    return pd.DataFrame(records)


def index_pipeline_results(
    es_url: str,
    indices: Dict[str, str],
    events: pd.DataFrame,
    alerts: pd.DataFrame,
    anomalies: pd.DataFrame,
    nodes: pd.DataFrame,
    edges: pd.DataFrame,
    reset: bool = True,
) -> Dict[str, int]:
    client = get_es_client(es_url)
    if not client.ping():
        raise ConnectionError(f"Elasticsearch is not available at {es_url}")

    data = {
        indices["events"]: (events, "event_id"),
        indices["alerts"]: (alerts, "alert_id"),
        indices["anomalies"]: (anomalies, "user"),
        indices["nodes"]: (nodes, "node_id"),
        indices["edges"]: (edges, "edge_id"),
    }

    results = {}
    for index_name, (df, id_column) in data.items():
        if reset:
            reset_index(client, index_name)
        results[index_name] = index_dataframe(client, index_name, df, id_column=id_column)

    return results
