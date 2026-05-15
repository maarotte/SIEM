# CyberGraph SIEM Kafka + Elasticsearch — дипломна версія

Прототип засобу виявлення кіберзагроз на основі графового аналізу.

## Що реалізовано

- Apache Kafka як брокер подій (`cyber.raw.events`).
- Elasticsearch як сховище нормалізованих подій, alerts, аномалій, вершин і ребер графа.
- 15 працівників підприємства з ПІБ, відділами, ролями, штатними IP, робочими хостами і типовими файлами.
- Місячний набір подій роботи підприємства.
- Фільтрація в dashboard за датою, працівником і категорією події.
- Більший перелік критичних файлів.
- Червоне підсвічування критичних подій і alerts.
- Окремий граф звернень конкретного працівника до ресурсів за обраний період.
- Скрипти для демонстрації нових подій: нормальна активність, нетипова IP, доступ до критичного файлу, brute-force, події поза робочим часом.

## Запуск інфраструктури

```cmd
cd /d D:\University\cybergraph_siem_kafka_elastic
docker compose up -d
docker ps
```

Мають бути `cybergraph-kafka` і `cybergraph-elasticsearch` зі статусом `Up`.

## Запуск Python-частини

```cmd
.\.venv\Scripts\activate
set OPENBLAS_NUM_THREADS=1
set OMP_NUM_THREADS=1
set MKL_NUM_THREADS=1
set NUMEXPR_NUM_THREADS=1
python 01_create_topics.py
python generate_sample_data.py
python 02_produce_events.py
python 03_consume_analyze_index.py
python -m streamlit run dashboard.py
```

Dashboard: http://localhost:8501

## Демонстрація нових подій

Нормальна подія, яка не має створювати критичний alert:

```cmd
python 04_send_normal_event.py
python 03_consume_analyze_index.py
```

Інцидент: вхід Олега Олександровича з нетипової IP та доступ до критичного файлу:

```cmd
python 05_send_unusual_ip_incident.py
python 03_consume_analyze_index.py
```

Інцидент: доступ до критичного файлу поза робочим часом:

```cmd
python 06_send_after_hours_incident.py
python 03_consume_analyze_index.py
```

Інцидент: brute-force:

```cmd
python 07_send_bruteforce_incident.py
python 03_consume_analyze_index.py
```

Після запуску інцидентного скрипта онови dashboard у браузері.

## Основні правила кореляції

- `brute_force` — багато невдалих входів за короткий проміжок часу.
- `successful_login_after_failures` — успішний вхід після серії невдалих спроб.
- `unusual_ip_login` — успішний вхід працівника з IP, яка не входить до його штатного профілю.
- `critical_asset_access` — доступ до критичного файлу.
- `lateral_movement` — взаємодія одного користувача з багатьма хостами за короткий час.
- `suspicious_process` — запуск підозрілого процесу.
- `after_hours_access` — подія високого ризику поза робочим часом.

## Основні файли

- `config/employees.json` — профілі працівників і перелік критичних файлів.
- `config/rules.json` — налаштування правил кореляції.
- `generate_sample_data.py` — генерація місячного набору подій.
- `02_produce_events.py` — передавання подій у Kafka.
- `03_consume_analyze_index.py` — читання з Kafka, нормалізація, аналіз, граф, запис в Elasticsearch.
- `dashboard.py` — Streamlit dashboard.
