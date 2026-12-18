"""Read/write probes for a disposable partition_lab, called only by migrations.py."""
import json
from pathlib import Path


def check_partitions(sql):
    root = Path(__file__).resolve().parents[2]
    sql((root / "database/experiments/daily_partitions.sql").read_text(encoding="utf-8"))
    first, second = "2026-12-17T16:59:59.999999Z", "2026-12-17T17:00:00Z"
    sql(f"""BEGIN;
        INSERT INTO partition_lab.request_registry VALUES
            ('SIM-R1','SIM-BANK-A','SIM-TRANSFER','SIM-INTENT','{first}','SIM-D1'),
            ('SIM-R2','SIM-BANK-A','SIM-TRANSFER','SIM-OTHER','{second}','SIM-D2');
        INSERT INTO partition_lab.decisions VALUES
            ('{first}','SIM-D1','SIM-R1','ALLOW'),('{second}','SIM-D2','SIM-R2','BLOCK');
        INSERT INTO partition_lab.event_registry VALUES
            ('SIM-E1','{first}','SIM-R1'),('SIM-E2','{second}','SIM-R1');
        INSERT INTO partition_lab.events VALUES
            ('{first}','SIM-E1','SIM-R1','{first}','SIM-D1','DECISION'),
            ('{second}','SIM-E2','SIM-R1','{first}','SIM-D1','OUTCOME');
        COMMIT;""")
    assert sql("SELECT tableoid::regclass::text FROM partition_lab.decisions WHERE request_id='SIM-R1';") == "partition_lab.decisions_20261217"
    assert sql("SELECT tableoid::regclass::text FROM partition_lab.decisions WHERE request_id='SIM-R2';") == "partition_lab.decisions_20261218"
    assert sql("SELECT tableoid::regclass::text FROM partition_lab.events WHERE event_id='SIM-E2';") == "partition_lab.events_20261218"
    snapshots = "SELECT jsonb_build_object('requests',(SELECT jsonb_agg(to_jsonb(r) ORDER BY request_id) FROM partition_lab.request_registry r)," \
                "'decisions',(SELECT jsonb_agg(to_jsonb(d) ORDER BY request_id) FROM partition_lab.decisions d)," \
                "'registry',(SELECT jsonb_agg(to_jsonb(r) ORDER BY event_id) FROM partition_lab.event_registry r)," \
                "'events',(SELECT jsonb_agg(to_jsonb(e) ORDER BY event_id) FROM partition_lab.events e));"
    original = sql(snapshots)
    for invalid in (
        f"INSERT INTO partition_lab.request_registry VALUES('SIM-DUP','SIM-BANK-A','SIM-TRANSFER','SIM-INTENT','{second}','SIM-DUP')",
        f"INSERT INTO partition_lab.decisions VALUES('{second}','SIM-DUP','SIM-R1','ALLOW')",
        f"INSERT INTO partition_lab.event_registry VALUES('SIM-E1','{second}','SIM-R1')",
        f"INSERT INTO partition_lab.event_registry VALUES('SIM-WRONG-TIME','{second}','SIM-R1'); "
        f"INSERT INTO partition_lab.events VALUES('{second}','SIM-WRONG-TIME','SIM-R1','{second}','SIM-D1','OUTCOME')",
        f"INSERT INTO partition_lab.event_registry VALUES('SIM-BAD','{second}','SIM-R2'); "
        f"INSERT INTO partition_lab.events VALUES('{second}','SIM-BAD','SIM-R2','{first}','SIM-D1','OUTCOME')",
        "INSERT INTO partition_lab.request_registry VALUES('SIM-NO-PART','SIM-BANK-A','SIM-TRANSFER','SIM-NO-PART','2026-12-19T17:00:00Z','SIM-NO-PART'); "
        "INSERT INTO partition_lab.decisions VALUES('2026-12-19T17:00:00Z','SIM-NO-PART','SIM-NO-PART','ALLOW')",
        "ALTER TABLE partition_lab.decisions DETACH PARTITION partition_lab.decisions_20261217",
    ):
        sql("BEGIN; " + invalid + "; COMMIT;", fail=True)
        assert sql(snapshots) == original
    for table in ("decisions", "events"):
        column = "decided_at" if table == "decisions" else "recorded_at"
        plan = json.loads(sql(f"EXPLAIN (FORMAT JSON,COSTS OFF) SELECT * FROM partition_lab.{table} "
                              f"WHERE {column}>='{second}' AND {column}<'2026-12-18T17:00:00Z';"))

        def relations(node):
            names = {node["Relation Name"]} if "Relation Name" in node else set()
            for child in node.get("Plans", []):
                names |= relations(child)
            return names

        assert relations(plan[0]["Plan"]) == {table + "_20261218"}, plan
    print("Partition evaluation passed: exact Vientiane midnight routing, late-outcome composite keys, "
          "cross-day intent/event uniqueness, 7 rejected operations and single-day planner pruning")
