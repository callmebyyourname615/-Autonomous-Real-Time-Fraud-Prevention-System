"""Measure existing sandbox queries with synthetic rows in a disposable cluster."""
import json
import math
from datetime import datetime, timezone
from pathlib import Path


def check_query_plans(sql):
    root = Path(__file__).resolve().parents[2]
    rows = 12000
    sql(f"""BEGIN;
        INSERT INTO sandbox.mock_requests
        SELECT 'SIM-LOAD-'||g,
            CASE WHEN g%2=0 THEN 'SIM-BANK-A' ELSE 'SIM-BANK-B' END,
            'SIM-TRANSFER','SIM-LOAD-'||g,
            encode(sha256(convert_to('SIM-LOAD-'||g,'UTF8')),'hex'),
            CASE WHEN g%10<8 THEN 'SIM-HOT' ELSE 'SIM-SENDER-'||(g%600) END,
            'LAK',clock_timestamp()-({rows}-g)*interval '1 second',
            convert_to(jsonb_build_object('mode','SYNTHETIC','reference','SIM-LOAD-'||g,'amountLak',100,
                'member',CASE WHEN g%2=0 THEN 'SIM-BANK-A' ELSE 'SIM-BANK-B' END,
                'sender',CASE WHEN g%10<8 THEN 'SIM-HOT' ELSE 'SIM-SENDER-'||(g%600) END,
                'service','SIM-TRANSFER','currency','LAK','receiver','SIM-RECIPIENT')::text,'UTF8'),
            decode(repeat('53',128),'hex'),'ALLOW','READY',
            jsonb_build_object('requestId','SIM-LOAD-'||g,'mode','SYNTHETIC','action','ALLOW',
                'state','READY','score',6,'attempts5m',1,'policyVersion','synthetic-points-v1',
                'modelVersion','synthetic-median-v1','featureVersion','synthetic-5m-v1','decidedAt',clock_timestamp())
        FROM generate_series(1,{rows}) g;
        INSERT INTO sandbox.mock_events(event_id,request_id,kind,state)
            SELECT request_id||':decision',request_id,'DECISION','READY' FROM sandbox.mock_requests;
        INSERT INTO sandbox.mock_outbox(event_id,published_at)
            SELECT event_id,CASE WHEN split_part(request_id,'-',3)::integer%100=0 THEN NULL ELSE clock_timestamp() END
            FROM sandbox.mock_events;
        COMMIT;
        ANALYZE sandbox.mock_requests; ANALYZE sandbox.mock_events; ANALYZE sandbox.mock_outbox;""")
    queries = {
        "intent_lookup": "SELECT request_id,state FROM sandbox.mock_requests WHERE member='SIM-BANK-A' "
                         "AND service='SIM-TRANSFER' AND idempotency_key='SIM-LOAD-12000'",
        "hot_sender_window": "SELECT request_id FROM sandbox.mock_requests WHERE member='SIM-BANK-A' "
                             "AND sender='SIM-HOT' AND currency='LAK' AND observed_at>=CURRENT_TIMESTAMP-interval '5 minutes' "
                             "AND observed_at<=CURRENT_TIMESTAMP",
        "hot_sender_volatile_clock": "SELECT request_id FROM sandbox.mock_requests WHERE member='SIM-BANK-A' "
                                     "AND sender='SIM-HOT' AND currency='LAK' AND observed_at>=clock_timestamp()-interval '5 minutes'",
        "pending_outbox": "SELECT o.event_id FROM sandbox.mock_outbox o JOIN sandbox.mock_events e USING(event_id) "
                          "WHERE o.published_at IS NULL AND o.quarantined_at IS NULL AND o.next_attempt_at<=clock_timestamp() "
                          "ORDER BY e.known_at,e.event_id LIMIT 10",
        "state_update_rolled_back": "UPDATE sandbox.mock_requests SET state='SENDING' "
                                    "WHERE request_id='SIM-LOAD-12000' RETURNING request_id",
    }
    original = sql("SELECT to_jsonb(r) FROM sandbox.mock_requests r WHERE request_id='SIM-LOAD-12000';")
    plans, summary = {}, {}
    for name, query in queries.items():
        source = "EXPLAIN (ANALYZE,BUFFERS,WAL,FORMAT JSON) " + query + ";"
        if name == "state_update_rolled_back":
            source = "BEGIN; " + source + " ROLLBACK;"
        result = json.loads(sql(source))[0]
        plan = result["Plan"]

        def indexes(node):
            names = {node["Index Name"]} if "Index Name" in node else set()
            for child in node.get("Plans", []):
                names |= indexes(child)
            return names

        plans[name] = result
        summary[name] = {"execution_ms": result["Execution Time"], "actual_rows": plan["Actual Rows"],
                         "shared_hit_blocks": plan.get("Shared Hit Blocks", 0),
                         "shared_read_blocks": plan.get("Shared Read Blocks", 0),
                         "root_wal_records": plan.get("WAL Records", 0),
                         "root_wal_bytes": plan.get("WAL Bytes", 0), "indexes": sorted(indexes(plan))}
    assert summary["intent_lookup"]["actual_rows"] == 1
    assert summary["intent_lookup"]["indexes"]
    assert summary["hot_sender_window"]["actual_rows"] > 0
    assert "mock_attempt_window" in summary["hot_sender_window"]["indexes"]
    assert summary["pending_outbox"]["actual_rows"] == 10
    assert "mock_outbox_ready" in summary["pending_outbox"]["indexes"]
    assert summary["state_update_rolled_back"]["root_wal_records"] > 0
    assert sql("SELECT to_jsonb(r) FROM sandbox.mock_requests r WHERE request_id='SIM-LOAD-12000';") == original
    sizes = json.loads(sql("""SELECT jsonb_agg(jsonb_build_object('table',c.relname,'rows',c.reltuples::bigint,
        'heap_bytes',pg_relation_size(c.oid),'index_bytes',pg_indexes_size(c.oid),
        'total_bytes',pg_total_relation_size(c.oid)) ORDER BY c.relname)
        FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='sandbox'
        AND c.relname IN ('mock_requests','mock_events','mock_outbox');"""))
    assert len(sizes) == 3 and all(table["rows"] == rows for table in sizes)
    assumed_daily = 2000000
    assumed_events = 5
    per_request = sum(table["total_bytes"] / rows * (1 if table["table"] == "mock_requests" else assumed_events)
                      for table in sizes)
    report = {
        "mode": "SYNTHETIC", "generated_at": datetime.now(timezone.utc).isoformat(),
        "postgres": sql("SELECT version();"), "fixture_rows_per_table": rows,
        "summary": summary, "plans": plans, "storage": sizes,
        "hypothetical_storage": {
            "assumed_requests_per_day": assumed_daily, "assumed_events_and_outbox_per_request": assumed_events,
            "estimated_primary_bytes": {str(days): math.ceil(per_request * assumed_daily * days) for days in (30, 90, 365)},
            "limits": "Linear warm-fixture extrapolation; excludes WAL retention, replicas, backups, other domains and real payload growth. Not a production capacity target.",
        },
        "measurement_limits": "Warm cache; one rolled-back state update measures root-node WAL only. No full request-commit write-amplification or durability forecast.",
        "blocked_queries": ["Member/reference history: no structured reference column or approved reference contract.",
                            "Incoming/outgoing token histories: no approved member/identifier/token schema or incoming account index.",
                            "Open cases: case tables and their access/status contract are not implemented."],
    }
    output = root / "artifacts/query-plan-report.json"
    temporary = output.with_suffix(".tmp")
    temporary.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    temporary.replace(output)
    print("Synthetic query/index/buffer/WAL measurements passed; report:", output)
    print(json.dumps(summary, sort_keys=True))
