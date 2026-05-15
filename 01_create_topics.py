from app.config import load_settings
from app.kafka_client import create_topic


def main():
    settings = load_settings()
    kafka = settings["kafka"]
    create_topic(
        bootstrap_servers=kafka["bootstrap_servers"],
        topic_name=kafka["raw_topic"],
        num_partitions=3,
        replication_factor=1,
    )


if __name__ == "__main__":
    main()
