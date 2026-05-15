import json
from pathlib import Path
from typing import Any, Dict


BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
CONFIG_DIR = BASE_DIR / "config"
OUTPUT_DIR = BASE_DIR / "outputs"

RAW_EVENTS_PATH = DATA_DIR / "sample_events.jsonl"
SETTINGS_PATH = CONFIG_DIR / "settings.json"
RULES_PATH = CONFIG_DIR / "rules.json"
EMPLOYEES_PATH = CONFIG_DIR / "employees.json"

NORMALIZED_EVENTS_PATH = OUTPUT_DIR / "normalized_events.csv"
ALERTS_PATH = OUTPUT_DIR / "alerts.csv"
ANOMALIES_PATH = OUTPUT_DIR / "anomalies.csv"
GRAPH_NODES_PATH = OUTPUT_DIR / "graph_nodes.csv"
GRAPH_EDGES_PATH = OUTPUT_DIR / "graph_edges.csv"


def load_json_config(path: Path) -> Dict[str, Any]:
    with path.open("r", encoding="utf-8") as file:
        return json.load(file)


def load_settings() -> Dict[str, Any]:
    return load_json_config(SETTINGS_PATH)


def load_rules_config() -> Dict[str, Any]:
    return load_json_config(RULES_PATH)


def load_employees_config() -> Dict[str, Any]:
    return load_json_config(EMPLOYEES_PATH)
