#!/usr/bin/env python3
"""Offline privacy-safe analyzer & candidate rule drafter for exported MariaDB TSVs.

Supports both Packet 34 (<table>.tsv) and Packet 35 (<table>.page-NNNN.tsv)
directories. Emits aggregate quality/coverage metrics, chronological draft vs
holdout alert-burden sweeps, and review-only candidate rule/policy drafts
without exposing any raw accounts, references, QR payloads, or customer data.
"""
import argparse
from collections import Counter, defaultdict, deque
import csv
import datetime as dt
from decimal import Decimal, InvalidOperation
import hashlib
import json
import math
import os
from pathlib import Path
import random
import re
import sys

csv.field_size_limit(1024 * 1024)

CONTRACT = "lmps-mariadb-tsv-analysis-v1"
TABLES = ["transfer", "transfer_hist", "inquiry", "inquiry_hist"]
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
PAGE_RE = re.compile(r"^(transfer|transfer_hist|inquiry|inquiry_hist)\.page-(\d{4})\.tsv$")
RESERVOIR_CAP = 50000
MAX_UNIQUE_DAYS = 60

R002_SWEEP = [3, 5, 8, 10, 15, 20, 30]
R014_SWEEP = [5, 10, 15, 20, 30, 50, 80]
FANOUT_5M_SWEEP = [3, 5, 8, 10, 15]
FANOUT_60M_SWEEP = [5, 10, 15, 20, 30]
FANIN_60M_SWEEP = [5, 10, 15, 20, 30, 50]
INQ_5M_SWEEP = [5, 10, 15, 20, 30]
FAIL_5M_SWEEP = [3, 5, 8, 10, 15]
AMT_5M_LAK_SWEEP = [50_000_000, 100_000_000, 200_000_000, 500_000_000, 1_000_000_000]
NIGHT_LAK_SWEEP = [10_000_000, 50_000_000, 100_000_000, 200_000_000]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


class Reservoir:
    """Deterministic reservoir sampler for bounded-memory percentile estimates."""

    def __init__(self, cap=RESERVOIR_CAP, seed=20261224):
        self.cap = cap
        self.rng = random.Random(seed)
        self.n = 0
        self.min_val = None
        self.max_val = None
        self.items = []

    def add(self, val):
        self.n += 1
        if self.min_val is None or val < self.min_val:
            self.min_val = val
        if self.max_val is None or val > self.max_val:
            self.max_val = val
        if len(self.items) < self.cap:
            self.items.append(val)
        else:
            j = self.rng.randrange(self.n)
            if j < self.cap:
                self.items[j] = val

    def summary(self, as_str=False):
        if self.n == 0:
            return {"count": 0, "exact": True, "min": None, "p50": None, "p90": None, "p95": None, "p99": None, "p999": None, "max": None}
        ordered = sorted(self.items)
        def pct(p):
            idx = max(0, min(len(ordered) - 1, math.ceil(p * len(ordered)) - 1))
            v = ordered[idx]
            return str(v) if as_str else v
        fmt = (lambda v: str(v)) if as_str else (lambda v: v)
        return {
            "count": self.n,
            "exact": self.n <= self.cap,
            "sampleSize": len(ordered),
            "min": fmt(self.min_val),
            "p50": pct(0.50),
            "p90": pct(0.90),
            "p95": pct(0.95),
            "p99": pct(0.99),
            "p999": pct(0.999),
            "max": fmt(self.max_val),
        }


def parse_dt(raw: str):
    if not raw or raw == "\\N":
        return None
    try:
        return dt.datetime.fromisoformat(raw)
    except ValueError:
        return None


def parse_dec(raw: str):
    if not raw or raw == "\\N":
        return None
    try:
        return Decimal(raw)
    except InvalidOperation:
        return None


def clean_val(raw: str):
    return None if raw is None or raw == "\\N" else raw


def discover_export(export_dir: Path, verify_hashes: bool):
    request_meta = None
    req_path = export_dir / "request.json"
    if req_path.exists():
        request_meta = json.loads(req_path.read_text(encoding="utf-8"))

    day_dirs = sorted(p for p in export_dir.iterdir() if p.is_dir() and DATE_RE.match(p.name))
    if not day_dirs:
        raise SystemExit("ANALYZE_NO_DATE_DIRECTORIES_FOUND")
    if len(day_dirs) > MAX_UNIQUE_DAYS:
        raise SystemExit("ANALYZE_TOO_MANY_DATE_DIRECTORIES")

    files_by_day = {}
    truncated_dates = set()
    verified_files = 0
    for ddir in day_dirs:
        date_str = ddir.name
        day_meta = None
        day_json = ddir / "day.json"
        if day_json.exists():
            day_meta = json.loads(day_json.read_text(encoding="utf-8"))
        table_files = {t: [] for t in TABLES}
        for p in sorted(ddir.iterdir()):
            if not p.is_file():
                continue
            m = PAGE_RE.match(p.name)
            if m:
                table_files[m.group(1)].append(p)
            elif p.name.endswith(".tsv") and p.stem in TABLES:
                table_files[p.stem].append(p)
        for t in TABLES:
            table_files[t].sort(key=lambda x: x.name)
            if day_meta and t in day_meta.get("tables", {}):
                tmeta = day_meta["tables"][t]
                if tmeta.get("truncated"):
                    truncated_dates.add(date_str)
                if verify_hashes:
                    if "pageSha256s" in tmeta:
                        actual_shas = [sha256_file(f) for f in table_files[t]]
                        if actual_shas != tmeta["pageSha256s"]:
                            raise SystemExit(f"ANALYZE_SHA256_MISMATCH:{date_str}:{t}")
                        verified_files += len(actual_shas)
                    elif "sha256" in tmeta and len(table_files[t]) == 1:
                        if sha256_file(table_files[t][0]) != tmeta["sha256"]:
                            raise SystemExit(f"ANALYZE_SHA256_MISMATCH:{date_str}:{t}")
                        verified_files += 1
        files_by_day[date_str] = table_files
    return request_meta, sorted(files_by_day), files_by_day, sorted(truncated_dates), verified_files


def iter_tsv_rows(paths):
    for p in paths:
        with p.open("r", encoding="utf-8", newline="") as f:
            reader = csv.DictReader(f, delimiter="\t")
            for row in reader:
                yield row


def hash_entity(prefix: str, member: str, account: str) -> str:
    # Ephemeral per-run keyed hash so raw accounts never linger in memory structures or debug outputs.
    return hashlib.blake2b(f"{prefix}|{member}|{account}".encode("utf-8"), digest_size=12).hexdigest()


class SweepTracker:
    """Tracks per-day alert volume and distinct affected entities across thresholds."""

    def __init__(self, thresholds):
        self.thresholds = list(thresholds)
        self.alerts_by_day = {th: Counter() for th in self.thresholds}
        self.entities_by_day = {th: defaultdict(set) for th in self.thresholds}

    def record(self, day_str, value, entity_key):
        for th in self.thresholds:
            if value >= th:
                self.alerts_by_day[th][day_str] += 1
                self.entities_by_day[th][day_str].add(entity_key)

    def summarize(self, draft_days, holdout_days):
        out = []
        for th in self.thresholds:
            def split_stats(days_list):
                if not days_list:
                    return {"days": 0, "totalAlerts": 0, "meanAlertsPerDay": 0.0, "maxAlertsPerDay": 0, "meanEntitiesPerDay": 0.0}
                counts = [self.alerts_by_day[th].get(d, 0) for d in days_list]
                ents = [len(self.entities_by_day[th].get(d, ())) for d in days_list]
                return {
                    "days": len(days_list),
                    "totalAlerts": sum(counts),
                    "meanAlertsPerDay": round(sum(counts) / len(days_list), 2),
                    "maxAlertsPerDay": max(counts),
                    "meanEntitiesPerDay": round(sum(ents) / len(days_list), 2),
                }
            out.append({
                "threshold": th,
                "draft": split_stats(draft_days),
                "holdout": split_stats(holdout_days),
            })
        return out


def pick_candidate_threshold(sweep_rows, target_alerts_per_day):
    """Select smallest threshold whose draft meanAlertsPerDay <= target (fallback to highest)."""
    if not sweep_rows:
        return None
    for item in sweep_rows:
        if item["draft"]["meanAlertsPerDay"] <= target_alerts_per_day:
            return item
    return sweep_rows[-1]


def analyze(export_dir: Path, member_override, draft_days_arg, target_alerts_per_day, verify_hashes):
    request_meta, dates, files_by_day, truncated_dates, verified_files = discover_export(export_dir, verify_hashes)
    selected_member = member_override or (request_meta.get("selectedMember") if request_meta else "UNKNOWN")

    if draft_days_arg is not None:
        draft_n = max(1, min(len(dates) - 1 if len(dates) > 1 else 1, draft_days_arg))
    elif len(dates) >= 28:
        draft_n = 21
    elif len(dates) >= 2:
        draft_n = max(1, round(len(dates) * 0.7))
    else:
        draft_n = 1
    draft_days = dates[:draft_n]
    holdout_days = dates[draft_n:]
    draft_set = set(draft_days)

    # Stream day-by-day so 30-day multi-million-row exports stay bounded in RAM.
    raw_table_counts = Counter()
    field_non_empty = {t: Counter() for t in TABLES}
    prev_transfer_keys = {}
    prev_inquiry_keys = {}
    unique_transfers = 0
    unique_inquiries = 0
    transfer_overlap = 0
    inquiry_overlap = 0

    result_counts = Counter()
    ccy_counts = Counter()
    txtype_counts = Counter()
    qrtype_counts = Counter()
    channel_counts = Counter()
    revert_counts = Counter()
    reconciled_counts = Counter()
    settled_counts = Counter()
    daily_transfer_counts = Counter()
    hourly_transfer_counts = Counter()
    minute_transfer_counts = Counter()
    amount_by_ccy = defaultdict(Reservoir)
    lak_band = {"below1000": 0, "in1000to200M": 0, "above200M": 0, "nonLakOrNull": 0}
    latency_ms = Reservoir()

    # Sliding window states persisted across day boundaries and pruned daily.
    s_60 = defaultdict(deque)
    s_300 = defaultdict(deque)
    s_amt_300 = defaultdict(deque)
    s_amt_sum = defaultdict(Decimal)
    s_fanout_300 = defaultdict(deque)
    s_fanout_300_cnt = defaultdict(Counter)
    s_fanout_3600 = defaultdict(deque)
    s_fanout_3600_cnt = defaultdict(Counter)
    r_fanin_3600 = defaultdict(deque)
    r_fanin_3600_cnt = defaultdict(Counter)
    s_fail_300 = defaultdict(deque)
    inq_300 = defaultdict(deque)

    dist_r002 = Reservoir()
    dist_r014 = Reservoir()
    dist_amt_5m = Reservoir()
    dist_fanout_5m = Reservoir()
    dist_fanout_60m = Reservoir()
    dist_fanin_60m = Reservoir()
    dist_fail_5m = Reservoir()
    dist_night_lak = Reservoir()
    dist_inq_5m = Reservoir()

    sw_r002 = SweepTracker(R002_SWEEP)
    sw_r014 = SweepTracker(R014_SWEEP)
    sw_amt_5m = SweepTracker(AMT_5M_LAK_SWEEP)
    sw_fanout_5m = SweepTracker(FANOUT_5M_SWEEP)
    sw_fanout_60m = SweepTracker(FANOUT_60M_SWEEP)
    sw_fanin_60m = SweepTracker(FANIN_60M_SWEEP)
    sw_fail_5m = SweepTracker(FAIL_5M_SWEEP)
    sw_night = SweepTracker(NIGHT_LAK_SWEEP)
    sw_inq_5m = SweepTracker(INQ_5M_SWEEP)

    valid_days_set = set(dates)
    dominant_result = None

    def prune_stale(cutoff_epoch):
        for store in (s_60, s_300, s_fail_300, inq_300):
            dead = [k for k, dq in store.items() if not dq or dq[-1] < cutoff_epoch]
            for k in dead:
                del store[k]
        dead_a = [k for k, dq in s_amt_300.items() if not dq or dq[-1][0] < cutoff_epoch]
        for k in dead_a:
            del s_amt_300[k]
            s_amt_sum.pop(k, None)
        for dq_map, cnt_map in ((s_fanout_300, s_fanout_300_cnt), (s_fanout_3600, s_fanout_3600_cnt), (r_fanin_3600, r_fanin_3600_cnt)):
            dead_g = [k for k, dq in dq_map.items() if not dq or dq[-1][0] < cutoff_epoch]
            for k in dead_g:
                del dq_map[k]
                cnt_map.pop(k, None)

    for date_str in dates:
        curr_transfer_keys = {}
        day_transfer_events = []
        day_result_counts = Counter()

        for t in ("transfer", "transfer_hist"):
            for row in iter_tsv_rows(files_by_day[date_str][t]):
                raw_table_counts[t] += 1
                for k, v in row.items():
                    if k not in ("source_table", "null_fields_json") and clean_val(v) not in (None, ""):
                        field_non_empty[t][k] += 1
                pk = (clean_val(row.get("id")), clean_val(row.get("requesttime")))
                prev_src = curr_transfer_keys.get(pk) or prev_transfer_keys.get(pk)
                if prev_src is not None:
                    if prev_src != t:
                        transfer_overlap += 1
                    continue
                curr_transfer_keys[pk] = t
                unique_transfers += 1

                tx_dt = parse_dt(row.get("txtime"))
                req_dt = parse_dt(row.get("requesttime"))
                resp_dt = parse_dt(row.get("responsetime"))
                if tx_dt is None:
                    continue
                tx_day = tx_dt.date().isoformat()
                if tx_day in valid_days_set:
                    daily_transfer_counts[tx_day] += 1
                    hourly_transfer_counts[f"{tx_dt.hour:02d}"] += 1
                    minute_transfer_counts[tx_dt.strftime("%Y-%m-%d %H:%M")] += 1

                if req_dt and resp_dt:
                    delta_ms = int((resp_dt - req_dt).total_seconds() * 1000)
                    if 0 <= delta_ms <= 3_600_000:
                        latency_ms.add(delta_ms)

                res = clean_val(row.get("result")) or "NULL"
                ccy = clean_val(row.get("ccy")) or "NULL"
                txtype = clean_val(row.get("txtype")) or "NULL"
                qrtype = clean_val(row.get("qrtype")) or "NULL"
                chan = clean_val(row.get("fromchannel")) or "NULL"
                rev = clean_val(row.get("shouldrevert")) or "NULL"
                rec = clean_val(row.get("isreconciled")) or "NULL"
                stl = clean_val(row.get("issettled")) or "NULL"

                result_counts[res] += 1
                day_result_counts[res] += 1
                ccy_counts[ccy] += 1
                txtype_counts[txtype] += 1
                qrtype_counts[qrtype] += 1
                channel_counts[chan] += 1
                revert_counts[rev] += 1
                reconciled_counts[rec] += 1
                settled_counts[stl] += 1

                amt = parse_dec(row.get("amount"))
                amt_lak = None
                if amt is not None:
                    amount_by_ccy[ccy].add(amt)
                    if ccy.upper() in ("LAK", "418"):
                        amt_lak = amt
                        if amt < Decimal("1000"):
                            lak_band["below1000"] += 1
                        elif amt <= Decimal("200000000"):
                            lak_band["in1000to200M"] += 1
                        else:
                            lak_band["above200M"] += 1
                    else:
                        lak_band["nonLakOrNull"] += 1
                else:
                    lak_band["nonLakOrNull"] += 1

                fm = clean_val(row.get("frommember")) or ""
                fa = clean_val(row.get("fromaccount")) or ""
                tm = clean_val(row.get("tomember")) or ""
                ta = clean_val(row.get("toaccount")) or ""
                s_hash = hash_entity("S", fm, fa) if (fm and fa) else None
                r_hash = hash_entity("R", tm, ta) if (tm and ta) else None
                epoch_s = int(tx_dt.replace(tzinfo=dt.timezone(dt.timedelta(hours=7))).timestamp())
                day_transfer_events.append((epoch_s, tx_day, tx_dt.hour, s_hash, r_hash, amt_lak, res))

        if dominant_result is None and day_result_counts:
            dominant_result = day_result_counts.most_common(1)[0][0]
        day_transfer_events.sort(key=lambda e: e[0])

        last_epoch = None
        for epoch_s, tx_day, hour, s_hash, r_hash, amt_lak, res in day_transfer_events:
            last_epoch = epoch_s
            in_window = tx_day in valid_days_set
            if s_hash is not None:
                dq60 = s_60[s_hash]
                dq60.append(epoch_s)
                while dq60 and epoch_s - dq60[0] > 60:
                    dq60.popleft()
                c60 = len(dq60)

                dq300 = s_300[s_hash]
                dq300.append(epoch_s)
                while dq300 and epoch_s - dq300[0] > 300:
                    dq300.popleft()
                c300 = len(dq300)

                if in_window:
                    dist_r002.add(c60)
                    dist_r014.add(c300)
                    sw_r002.record(tx_day, c60, s_hash)
                    sw_r014.record(tx_day, c300, s_hash)

                if amt_lak is not None:
                    dqa = s_amt_300[s_hash]
                    dqa.append((epoch_s, amt_lak))
                    s_amt_sum[s_hash] += amt_lak
                    while dqa and epoch_s - dqa[0][0] > 300:
                        _, old_a = dqa.popleft()
                        s_amt_sum[s_hash] -= old_a
                    if in_window:
                        dist_amt_5m.add(s_amt_sum[s_hash])
                        sw_amt_5m.record(tx_day, int(s_amt_sum[s_hash]), s_hash)
                        if 0 <= hour < 5:
                            dist_night_lak.add(amt_lak)
                            sw_night.record(tx_day, int(amt_lak), s_hash)

                if r_hash is not None:
                    dqf5 = s_fanout_300[s_hash]
                    cf5 = s_fanout_300_cnt[s_hash]
                    dqf5.append((epoch_s, r_hash))
                    cf5[r_hash] += 1
                    while dqf5 and epoch_s - dqf5[0][0] > 300:
                        _, old_r = dqf5.popleft()
                        cf5[old_r] -= 1
                        if cf5[old_r] <= 0:
                            del cf5[old_r]

                    dqf60 = s_fanout_3600[s_hash]
                    cf60 = s_fanout_3600_cnt[s_hash]
                    dqf60.append((epoch_s, r_hash))
                    cf60[r_hash] += 1
                    while dqf60 and epoch_s - dqf60[0][0] > 3600:
                        _, old_r = dqf60.popleft()
                        cf60[old_r] -= 1
                        if cf60[old_r] <= 0:
                            del cf60[old_r]

                    if in_window:
                        dist_fanout_5m.add(len(cf5))
                        dist_fanout_60m.add(len(cf60))
                        sw_fanout_5m.record(tx_day, len(cf5), s_hash)
                        sw_fanout_60m.record(tx_day, len(cf60), s_hash)

                if dominant_result is not None and res != dominant_result:
                    dqfl = s_fail_300[s_hash]
                    dqfl.append(epoch_s)
                    while dqfl and epoch_s - dqfl[0] > 300:
                        dqfl.popleft()
                    if in_window:
                        dist_fail_5m.add(len(dqfl))
                        sw_fail_5m.record(tx_day, len(dqfl), s_hash)

            if r_hash is not None and s_hash is not None:
                dqin = r_fanin_3600[r_hash]
                cin = r_fanin_3600_cnt[r_hash]
                dqin.append((epoch_s, s_hash))
                cin[s_hash] += 1
                while dqin and epoch_s - dqin[0][0] > 3600:
                    _, old_s = dqin.popleft()
                    cin[old_s] -= 1
                    if cin[old_s] <= 0:
                        del cin[old_s]
                if in_window:
                    dist_fanin_60m.add(len(cin))
                    sw_fanin_60m.record(tx_day, len(cin), r_hash)

        curr_inquiry_keys = {}
        day_inquiry_events = []
        for t in ("inquiry", "inquiry_hist"):
            for row in iter_tsv_rows(files_by_day[date_str][t]):
                raw_table_counts[t] += 1
                for k, v in row.items():
                    if k not in ("source_table", "null_fields_json") and clean_val(v) not in (None, ""):
                        field_non_empty[t][k] += 1
                pk = (clean_val(row.get("id")), clean_val(row.get("requesttime")))
                prev_src = curr_inquiry_keys.get(pk) or prev_inquiry_keys.get(pk)
                if prev_src is not None:
                    if prev_src != t:
                        inquiry_overlap += 1
                    continue
                curr_inquiry_keys[pk] = t
                unique_inquiries += 1
                req_dt = parse_dt(row.get("requesttime"))
                if req_dt is None:
                    continue
                fm = clean_val(row.get("frommember")) or ""
                fa = clean_val(row.get("fromaccount")) or ""
                s_hash = hash_entity("S", fm, fa) if (fm and fa) else None
                if s_hash is not None:
                    epoch_s = int(req_dt.replace(tzinfo=dt.timezone(dt.timedelta(hours=7))).timestamp())
                    day_inquiry_events.append((epoch_s, req_dt.date().isoformat(), s_hash))

        day_inquiry_events.sort(key=lambda e: e[0])
        for epoch_s, inq_day, s_hash in day_inquiry_events:
            dq = inq_300[s_hash]
            dq.append(epoch_s)
            while dq and epoch_s - dq[0] > 300:
                dq.popleft()
            if inq_day in valid_days_set:
                dist_inq_5m.add(len(dq))
                sw_inq_5m.record(inq_day, len(dq), s_hash)

        prev_transfer_keys = curr_transfer_keys
        prev_inquiry_keys = curr_inquiry_keys
        if last_epoch is not None:
            prune_stale(last_epoch - 3600)

    seen_transfer_keys_count = unique_transfers
    seen_inquiry_keys_count = unique_inquiries

    sweeps = {
        "R002_sender_60s": sw_r002.summarize(draft_days, holdout_days),
        "R014_sender_300s": sw_r014.summarize(draft_days, holdout_days),
        "CAND_AMT_5M_LAK": sw_amt_5m.summarize(draft_days, holdout_days),
        "CAND_FANOUT_5M": sw_fanout_5m.summarize(draft_days, holdout_days),
        "CAND_FANOUT_60M": sw_fanout_60m.summarize(draft_days, holdout_days),
        "CAND_FANIN_60M": sw_fanin_60m.summarize(draft_days, holdout_days),
        "CAND_INQ_PROBE_5M": sw_inq_5m.summarize(draft_days, holdout_days),
        "CAND_FAIL_BURST_5M": sw_fail_5m.summarize(draft_days, holdout_days),
        "CAND_NIGHT_HIGHVAL_LAK": sw_night.summarize(draft_days, holdout_days),
    }

    picks = {k: pick_candidate_threshold(v, target_alerts_per_day) for k, v in sweeps.items()}

    peak_tpm = max(minute_transfer_counts.values(), default=0)
    report = {
        "contract": CONTRACT,
        "generatedAtUtc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "exportContract": request_meta.get("contract") if request_meta else "UNKNOWN",
        "selectedMember": selected_member,
        "totalDays": len(dates),
        "dates": {"start": dates[0], "end": dates[-1], "draftDays": draft_days, "holdoutDays": holdout_days},
        "truncatedDates": truncated_dates,
        "hashVerifiedFiles": verified_files,
        "dataCompletenessWarning": (
            "TRUNCATED_INPUT_SAMPLE_NOT_COMPLETE_HISTORY" if truncated_dates
            else "NO_EXPORT_TRUNCATION_BUT_SOURCE_RETENTION_UNVERIFIED"
        ),
        "rowCounts": {
            "rawByTable": dict(raw_table_counts),
            "uniqueTransfersByPK": seen_transfer_keys_count,
            "transferCurrentHistOverlap": transfer_overlap,
            "uniqueInquiriesByPK": seen_inquiry_keys_count,
            "inquiryCurrentHistOverlap": inquiry_overlap,
        },
        "fieldNonEmptyCounts": {t: dict(field_non_empty[t]) for t in TABLES},
        "categoricalDistributions": {
            "result": dict(result_counts.most_common(30)),
            "dominantResultHeuristic": dominant_result,
            "ccy": dict(ccy_counts.most_common(20)),
            "txtype": dict(txtype_counts.most_common(30)),
            "qrtype": dict(qrtype_counts.most_common(20)),
            "fromchannel": dict(channel_counts.most_common(20)),
            "shouldrevert": dict(revert_counts.most_common(10)),
            "isreconciled": dict(reconciled_counts.most_common(10)),
            "issettled": dict(settled_counts.most_common(10)),
        },
        "amountDistributionsByCcy": {c: r.summary(as_str=True) for c, r in amount_by_ccy.items()},
        "ownerLakBand1000to200M": lak_band,
        "trafficProfile": {
            "dailyTransfers": {d: daily_transfer_counts.get(d, 0) for d in dates},
            "hourlyTransfersUtcPlus7": {f"{h:02d}": hourly_transfer_counts.get(f"{h:02d}", 0) for h in range(24)},
            "peakTransfersPerMinute": peak_tpm,
            "impliedPeakTps": round(peak_tpm / 60.0, 2),
            "responseLatencyMs": latency_ms.summary(),
        },
        "signalDistributions": {
            "R002_sender_60s": dist_r002.summary(),
            "R014_sender_300s": dist_r014.summary(),
            "CAND_AMT_5M_LAK": dist_amt_5m.summary(as_str=True),
            "CAND_FANOUT_5M": dist_fanout_5m.summary(),
            "CAND_FANOUT_60M": dist_fanout_60m.summary(),
            "CAND_FANIN_60M": dist_fanin_60m.summary(),
            "CAND_INQ_PROBE_5M": dist_inq_5m.summary(),
            "CAND_FAIL_BURST_5M": dist_fail_5m.summary(),
            "CAND_NIGHT_HIGHVAL_LAK": dist_night_lak.summary(as_str=True),
        },
        "thresholdSweeps": sweeps,
        "safety": {
            "policy": "NONE",
            "approved": False,
            "fraudAccuracy": "UNAVAILABLE_NO_LABELS",
            "financialOutcome": "UNKNOWN_UNMAPPED",
            "receiverAccountMapping": "UNAVAILABLE_RAW_REPRESENTATION_ONLY",
            "scoringEnabled": False,
            "dispatchEnabled": False,
            "blockingEnabled": False,
            "productionReady": False,
        },
    }

    r002_val = picks["R002_sender_60s"]["threshold"] if picks["R002_sender_60s"] else None
    r014_val = picks["R014_sender_300s"]["threshold"] if picks["R014_sender_300s"] else None
    if r002_val is not None and r014_val is not None and r014_val < r002_val:
        r014_val = r002_val

    drafts = {
        "contract": "lmps-candidate-rule-drafts-v1",
        "generatedAtUtc": report["generatedAtUtc"],
        "targetAlertsPerDayUsedForSuggestion": target_alerts_per_day,
        "approved": False,
        "purpose": "CANDIDATE_REVIEW_ONLY_DO_NOT_ACTIVATE_WITHOUT_OWNER_REVIEW",
        "fraudAccuracy": "UNAVAILABLE_NO_LABELS",
        "scoringEnabled": False,
        "dispatchEnabled": False,
        "blockingEnabled": False,
        "productionReady": False,
        "r002_r014_policy_request_template": {
            "schemaVersion": "lmps-r002-r014-policy-request-v1",
            "version": "FILL_OWNER_REVIEW_VERSION_E_G_CAND_20261224_01",
            "evidenceRef": "FILL_OWNER_ANALYSIS_REPORT_SHA_OR_TICKET",
            "issuedAt": "FILL_UTC_ISO8601_START",
            "expiresAt": "FILL_UTC_ISO8601_END_MAX_24H",
            "members": [selected_member],
            "r002MinTransactions": r002_val,
            "r014MinTransactions": r014_val,
        },
        "candidateRules": [
            {
                "id": "R002",
                "coreStatus": "IMPLEMENTED_IN_SENDER_FREQUENCY_GO",
                "description": "High-frequency sender velocity in 60s (UTC+7 txtime, distinct id+requesttime)",
                "windowSeconds": 60,
                "suggestedReviewThreshold": r002_val,
                "evidence": picks["R002_sender_60s"],
            },
            {
                "id": "R014",
                "coreStatus": "IMPLEMENTED_IN_SENDER_FREQUENCY_GO",
                "description": "Sustained sender velocity in 300s (UTC+7 txtime, distinct id+requesttime)",
                "windowSeconds": 300,
                "suggestedReviewThreshold": r014_val,
                "evidence": picks["R014_sender_300s"],
            },
            {
                "id": "CAND-AMT-5M",
                "coreStatus": "NEW_RULE_NEEDS_CURRENCY_UNIT_CONFIRMATION",
                "description": "Rapid cumulative LAK outgoing transfer amount per sender in 300s",
                "windowSeconds": 300,
                "suggestedReviewThreshold": picks["CAND_AMT_5M_LAK"]["threshold"] if picks["CAND_AMT_5M_LAK"] else None,
                "evidence": picks["CAND_AMT_5M_LAK"],
            },
            {
                "id": "CAND-FANOUT-5M",
                "coreStatus": "NEW_RULE_NEEDS_RECEIVER_MAPPING_REVIEW",
                "description": "Mule spraying: distinct (tomember,toaccount) receivers per sender in 300s",
                "windowSeconds": 300,
                "suggestedReviewThreshold": picks["CAND_FANOUT_5M"]["threshold"] if picks["CAND_FANOUT_5M"] else None,
                "evidence": picks["CAND_FANOUT_5M"],
            },
            {
                "id": "CAND-FANOUT-60M",
                "coreStatus": "NEW_RULE_NEEDS_RECEIVER_MAPPING_REVIEW",
                "description": "Sustained fan-out: distinct receivers per sender in 3600s",
                "windowSeconds": 3600,
                "suggestedReviewThreshold": picks["CAND_FANOUT_60M"]["threshold"] if picks["CAND_FANOUT_60M"] else None,
                "evidence": picks["CAND_FANOUT_60M"],
            },
            {
                "id": "CAND-FANIN-60M",
                "coreStatus": "NEW_RULE_NEEDS_RECEIVER_MAPPING_REVIEW",
                "description": "Collection mule: distinct senders paying one (tomember,toaccount) in 3600s",
                "windowSeconds": 3600,
                "suggestedReviewThreshold": picks["CAND_FANIN_60M"]["threshold"] if picks["CAND_FANIN_60M"] else None,
                "evidence": picks["CAND_FANIN_60M"],
            },
            {
                "id": "CAND-INQ-PROBE-5M",
                "coreStatus": "NEW_RULE_NEEDS_INQUIRY_STREAM_INTEGRATION",
                "description": "Account probing: high inquiry count per sender in 300s (inquiry+inquiry_hist)",
                "windowSeconds": 300,
                "suggestedReviewThreshold": picks["CAND_INQ_PROBE_5M"]["threshold"] if picks["CAND_INQ_PROBE_5M"] else None,
                "evidence": picks["CAND_INQ_PROBE_5M"],
            },
            {
                "id": "CAND-FAIL-BURST-5M",
                "coreStatus": "NEW_RULE_NEEDS_CONFIRMED_RESULT_CODE_MAPPING",
                "description": "Repeated non-dominant result codes per sender in 300s",
                "windowSeconds": 300,
                "suggestedReviewThreshold": picks["CAND_FAIL_BURST_5M"]["threshold"] if picks["CAND_FAIL_BURST_5M"] else None,
                "evidence": picks["CAND_FAIL_BURST_5M"],
            },
            {
                "id": "CAND-NIGHT-HIGHVAL",
                "coreStatus": "NEW_RULE_NEEDS_CURRENCY_UNIT_CONFIRMATION",
                "description": "High-value LAK transfer during 00:00-05:00 Laos time (UTC+7)",
                "windowSeconds": 0,
                "suggestedReviewThreshold": picks["CAND_NIGHT_HIGHVAL_LAK"]["threshold"] if picks["CAND_NIGHT_HIGHVAL_LAK"] else None,
                "evidence": picks["CAND_NIGHT_HIGHVAL_LAK"],
            },
        ],
    }

    md_lines = [
        f"# 30-Day MariaDB TSV Analysis Summary ({selected_member})",
        "",
        f"- **Date Range (UTC+7):** `{dates[0]}` → `{dates[-1]}` (`{len(dates)}` days; Draft `{len(draft_days)}`d / Holdout `{len(holdout_days)}`d)",
        f"- **Truncated Dates:** `{len(truncated_dates)}` ({report['dataCompletenessWarning']})",
        f"- **Unique Transfers (transfer + transfer_hist):** `{seen_transfer_keys_count:,}` (overlap: `{transfer_overlap:,}`)",
        f"- **Unique Inquiries (inquiry + inquiry_hist):** `{seen_inquiry_keys_count:,}` (overlap: `{inquiry_overlap:,}`)",
        f"- **Peak Transfer Rate:** `{peak_tpm:,}` tx/min (`{report['trafficProfile']['impliedPeakTps']}` tx/sec)",
        "- **Safety Gate:** `POLICY=NONE`, `fraudAccuracy=UNAVAILABLE_NO_LABELS`, `scoringEnabled=false`, `blockingEnabled=false`",
        "",
        "## Suggested Review Thresholds (Target <= " + str(target_alerts_per_day) + " alerts/day on Draft Split)",
        "",
        "| Rule ID | Status | Suggested Threshold | Draft Alerts/Day (Max) | Holdout Alerts/Day (Max) |",
        "|---|---|---:|---:|---:|",
    ]
    for cr in drafts["candidateRules"]:
        ev = cr["evidence"]
        d_str = f"{ev['draft']['meanAlertsPerDay']} ({ev['draft']['maxAlertsPerDay']})" if ev else "N/A"
        h_str = f"{ev['holdout']['meanAlertsPerDay']} ({ev['holdout']['maxAlertsPerDay']})" if ev else "N/A"
        md_lines.append(f"| `{cr['id']}` | `{cr['coreStatus']}` | `{cr['suggestedReviewThreshold']}` | {d_str} | {h_str} |")
    md_lines.append("")
    md_lines.append("> Zero PII is included in this summary. Return `safe-analysis-summary.md` / `safe-analysis-report.json` to refine thresholds before writing/activating any rule.")

    return report, drafts, "\n".join(md_lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--export-dir", required=True, help="Path to mariadb-paged30.* or mariadb-review30.* directory")
    parser.add_argument("--output-dir", help="Private output directory for reports (default: <export-dir>/analysis-<utc>)")
    parser.add_argument("--member", help="Member code override (defaults to request.json selectedMember)")
    parser.add_argument("--draft-days", type=int, help="Number of earliest days for draft calibration (default 21 for 30d)")
    parser.add_argument("--target-alerts-per-day", type=float, default=20.0, help="Target max mean alerts/day on draft split")
    parser.add_argument("--skip-hash-check", action="store_true", help="Skip SHA-256 verification of TSV pages")
    args = parser.parse_args()

    os.umask(0o077)
    export_dir = Path(args.export_dir).resolve()
    if not export_dir.is_dir():
        raise SystemExit("ANALYZE_EXPORT_DIR_NOT_FOUND")

    report, drafts, summary_md = analyze(
        export_dir, args.member, args.draft_days, args.target_alerts_per_day, not args.skip_hash_check
    )
    out_dir = Path(args.output_dir).resolve() if args.output_dir else (
        export_dir / ("analysis-" + dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ"))
    )
    out_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    (out_dir / "safe-analysis-report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    (out_dir / "candidate-rule-drafts.json").write_text(json.dumps(drafts, indent=2) + "\n", encoding="utf-8")
    (out_dir / "safe-analysis-summary.md").write_text(summary_md, encoding="utf-8")
    print(f"MARIA_TSV_ANALYSIS_FINISHED {out_dir}")
    print(summary_md, end="")


if __name__ == "__main__":
    main()
