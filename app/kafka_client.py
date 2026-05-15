import json
import time
from pathlib import Path
from typing import Dict, Any, List

from confluent_kafka import Consumer, KafkaException, Producer
from confluent_kafka.admin import AdminClient, NewTopic


def create_topic(bootstrap_servers: str, topic_name: str, num_partitions: int = 3, replication_factor: int = 1) -> None:
    """Create a Kafka topic if it does not exist."""
    admin = AdminClient({"bootstrap.servers": bootstrap_servers})
    existing = admin.list_topics(timeout=10).topics

    if topic_name in existing:
        print(f"Kafka topic already exists: {topic_name}")
        return

    futures = admin.create_topics([
        NewTopic(topic_name, num_partitions=num_partitions, replication_factor=replication_factor)
    ])

    for topic, future in futures.items():
        try:
            future.result()
            print(f"Created Kafka topic: {topic}")
        except Exception as exc:
            print(f"Could not create topic {topic}: {exc}")


def produce_jsonl_to_kafka(bootstrap_servers: str, topic_name: str, jsonl_path: Path) -> int:
    """Send JSONL events to Kafka as JSON messages."""
    if not jsonl_path.exists():
        raise FileNotFoundError(f"File not found: {jsonl_path}")

    producer = Producer({
        "bootstrap.servers": bootstrap_servers,
        "client.id": "cybergraph-producer",
    })

    delivered = 0

    def delivery_report(err, msg):
        if err is not None:
            print(f"Delivery failed: {err}")
        else:
            print(f"Delivered to {msg.topic()} [{msg.partition()}] offset {msg.offset()}")

    with jsonl_path.open("r", encoding="utf-8") as file:
        for line in file:
            line = line.strip()
            if not line:
                continue
            event = json.loads(line)
            key = str(event.get("event_id", "")).encode("utf-8")
            producer.produce(
                topic_name,
                key=key,
                value=json.dumps(event, ensure_ascii=False).encode("utf-8"),
                callback=delivery_report,
            )
            producer.poll(0)
            delivered += 1

    producer.flush()
    return delivered


def consume_events_from_kafka(
    bootstrap_servers: str,
    topic_name: str,
    group_id: str,
    max_messages: int = 500,
    idle_timeout_seconds: int = 8,
) -> List[Dict[str, Any]]:
    """Consume a finite batch of events from Kafka.

    The function is intentionally finite so it is convenient for diploma demonstration.
    It stops when max_messages is reached or no messages are received for idle_timeout_seconds.
    """
    consumer = Consumer({
        "bootstrap.servers": bootstrap_servers,
        "group.id": f"{group_id}-{int(time.time())}",
        "auto.offset.reset": "earliest",
        "enable.auto.commit": False,
    })

    consumer.subscribe([topic_name])
    events: List[Dict[str, Any]] = []
    last_message_time = time.time()

    try:
        while len(events) < max_messages:
            msg = consumer.poll(timeout=1.0)

            if msg is None:
                if time.time() - last_message_time > idle_timeout_seconds:
                    break
                continue

            if msg.error():
                raise KafkaException(msg.error())

            last_message_time = time.time()
            try:
                events.append(json.loads(msg.value().decode("utf-8")))
            except json.JSONDecodeError as exc:
                print(f"Skipped invalid Kafka message: {exc}")

    finally:
        consumer.close()

    return events
