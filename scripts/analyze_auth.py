"""Analisa registros CSV locais de autenticação; não realiza conexões de rede."""
import csv
import sys
from collections import defaultdict, deque
from datetime import datetime, timedelta
from pathlib import Path

WINDOW = timedelta(minutes=5)
ACCOUNT_THRESHOLD = 5
DISTINCT_USERS_THRESHOLD = 4
FIELDS = {"timestamp", "source", "service", "user", "result"}


def analyze(path):
    with Path(path).open(encoding="utf-8", newline="") as file:
        reader = csv.DictReader(file)
        if not FIELDS.issubset(reader.fieldnames or []):
            raise ValueError("CSV sem as colunas obrigatórias")
        events = []
        for row in reader:
            if row["result"] not in {"failure", "success"}:
                raise ValueError("Resultado desconhecido")
            timestamp = datetime.fromisoformat(row["timestamp"].replace("Z", "+00:00"))
            if timestamp.tzinfo is None:
                raise ValueError("Timestamp sem fuso horário")
            events.append((timestamp, row))
    events.sort(key=lambda event: event[0])
    accounts = defaultdict(deque)
    origins = defaultdict(deque)
    alerts = []
    emitted = set()
    for timestamp, row in events:
        if row["result"] != "failure":
            continue
        origin = (row["source"], row["service"])
        account = (*origin, row["user"])
        account_queue = accounts[account]
        account_queue.append(timestamp)
        while timestamp - account_queue[0] > WINDOW:
            account_queue.popleft()

        origin_queue = origins[origin]
        origin_queue.append((timestamp, row["user"]))
        while timestamp - origin_queue[0][0] > WINDOW:
            origin_queue.popleft()
        distinct = len({user for _, user in origin_queue})

        candidates = [
            ("T1110.001", account, len(account_queue), ACCOUNT_THRESHOLD,
             f"conta={row['user']}", "falhas"),
            ("T1110.003", origin, distinct, DISTINCT_USERS_THRESHOLD,
             "múltiplas contas", "contas distintas"),
        ]
        for technique, key, count, threshold, detail, unit in candidates:
            marker = (technique, key)
            if count >= threshold and marker not in emitted:
                emitted.add(marker)
                alerts.append(
                    f"{timestamp.isoformat()} | {technique} | "
                    f"origem={origin[0]} | serviço={origin[1]} | "
                    f"{detail} | {count} {unit}"
                )

    failures = sum(row["result"] == "failure" for _, row in events)
    return len(events), failures, alerts


def main():
    if len(sys.argv) != 2:
        raise SystemExit("Uso: python scripts/analyze_auth.py arquivo.csv")
    total, failures, alerts = analyze(sys.argv[1])
    print(f"Eventos: {total} | Falhas: {failures} | Sucessos: {total - failures}")
    print(f"Alertas: {len(alerts)}")
    for alert in alerts:
        print(alert)


if __name__ == "__main__":
    main()
