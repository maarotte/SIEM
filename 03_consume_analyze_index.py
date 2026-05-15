from app.config import load_settings, load_rules_config
from app.kafka_client import consume_events_from_kafka
from app.pipeline import run_analysis_and_index


def main():
    settings = load_settings()
    rules_config = load_rules_config()

    kafka = settings["kafka"]
    consumer_settings = settings["consumer"]
    elastic = settings["elasticsearch"]

    raw_events = consume_events_from_kafka(
        bootstrap_servers=kafka["bootstrap_servers"],
        topic_name=kafka["raw_topic"],
        group_id=kafka["consumer_group"],
        max_messages=consumer_settings["max_messages"],
        idle_timeout_seconds=consumer_settings["idle_timeout_seconds"],
    )

    if not raw_events:
        print("No Kafka events consumed. Run generate_sample_data.py and 02_produce_events.py first.")
        return

    result = run_analysis_and_index(
        raw_events=raw_events,
        rules_config=rules_config,
        es_url=elastic["url"],
        indices=elastic["indices"],
    )

    print("Kafka → Analysis → Elasticsearch pipeline completed.")
    print(f"Consumed raw events: {len(raw_events)}")
    print(f"Normalized events: {result['events']}")
    print(f"Alerts: {result['alerts']}")
    print(f"Anomalous users: {result['anomalies']}")
    print(f"Graph nodes: {result['graph_nodes']}")
    print(f"Graph edges: {result['graph_edges']}")
    print("Indexed documents:")
    for index_name, count in result["indexed"].items():
        print(f"  {index_name}: {count}")


if __name__ == "__main__":
    main()
