from app.config import RAW_EVENTS_PATH, load_settings
from app.kafka_client import produce_jsonl_to_kafka


def main():
    settings = load_settings()
    kafka = settings["kafka"]

    delivered = produce_jsonl_to_kafka(
        bootstrap_servers=kafka["bootstrap_servers"],
        topic_name=kafka["raw_topic"],
        jsonl_path=RAW_EVENTS_PATH,
    )

    print(f"Sent {delivered} events to Kafka topic: {kafka['raw_topic']}")


if __name__ == "__main__":
    main()
