"""Fit a median amount baseline to synthetic history and emit a deterministic replay."""
import csv
import json
import statistics
from datetime import datetime, timedelta
from pathlib import Path


def fit(path):
    profiles = {}
    with path.open() as source:
        rows = csv.reader(source)
        next(rows)
        for sender, *history in rows:
            amounts = list(map(int, history))
            if sender in profiles or not sender.startswith("SIM-") or len(amounts) != 7 or min(amounts) <= 0:
                raise ValueError("Expected unique synthetic senders and seven positive daily amounts")
            profiles[sender] = statistics.median(amounts)
    return profiles


def replay(profiles):
    senders = list(profiles)
    start = datetime.fromisoformat("2026-12-17T09:00:00+07:00")
    transfers = []
    for slot, count in enumerate([3, 5, 4, 8, 5, 7, 4, 6, 9, 5, 8, 10]):
        for offset in range(count):
            i = len(transfers)
            burst = slot in (3, 8, 11) and offset >= count - 4
            sender = senders[0 if burst else i % len(senders)]
            ratio = 12 if i % 11 == 8 or (burst and offset == count - 1) else (4 if i % 7 == 2 else 1)
            transfers.append(dict(
                reference=f"SIM-{1001+i}",
                time=(start + timedelta(seconds=slot*300 + offset*28)).isoformat(),
                sender=sender,
                receiver=f"SIM-R{(i*7)%19:02d}",
                amountLak=profiles[sender]*ratio + (i%5)*10000,
            ))
    return transfers


if __name__ == "__main__":
    model = fit(Path("database/seeds/history.csv"))
    print(json.dumps({"profiles": model, "transfers": replay(model)}))
