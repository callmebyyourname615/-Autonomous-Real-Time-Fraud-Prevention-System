#!/usr/bin/env python3
"""Offline privacy-safe analyzer & candidate rule drafter (v2) for exported MariaDB TSVs.

Supports Packet 34 (<table>.tsv) and Packet 35/36 (<table>.page-NNNN.tsv).
Streams day-by-day in bounded RAM, reports raw + 15-min episode-deduped alert
burden across Draft (21d) vs Holdout (9d), separates P2P (qrtype=NULL) from QR
merchants, separates account-abuse failures from system downtime, measures
top-sender concentration (Zero-PII), and evaluates 21-day baseline ATO ratios.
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

CONTRACT = "lmps-mariadb-tsv-analysis-v2"
TABLES = ["transfer", "transfer_hist", "inquiry", "inquiry_hist"]
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
PAGE_RE = re.compile(r"^(transfer|transfer_hist|inquiry|inquiry_hist)\.page-(\d{4})\.tsv$")
RESERVOIR_CAP = 50000
MAX_UNIQUE_DAYS = 60
EPISODE_COOLDOWN_SEC = 900  # 15-minute per-entity episode deduplication
SENDER_BASELINE_CAP = 31    # Bounded per-sender draft sample for ATO median

# Real BCEL account/limit/law abuse result codes (excludes TEMPORARY_DOWN / ITMX infra errors).
ABUSE_RESULTS = {
    "EXCEED_LITMIT",
    "ACCOUNT_BLOCKED_BY_LAW",
    "ACCOUNT_CLOSED",
    "ACCOUNT_CLASS_NOT_ALLOW",
    "ACCOUNT_STATUS_NOT_ALLOW",
    "MAXIMUM_BALANCE_REACHED",
    "0013: The total balance of receiver account is over limit. Max allowed balance.",
    "QR_WAS_PAID_ALREADY",
    "DECLINE",
    "Invalid merchant",
}

R002_SWEEP = [5, 8, 10, 15, 20, 30, 50]
R014_SWEEP = [10, 15, 20, 30, 50, 80, 120]
FANOUT_5M_SWEEP = [5, 8, 10, 15, 20, 30]
FANOUT_P2P_5M_SWEEP = [3, 5, 8, 10, 15]
FANOUT_60M_SWEEP = [10, 15, 20, 30, 50]
FANIN_60M_SWEEP = [15, 20, 30, 50, 80]
FANIN_P2P_60M_SWEEP = [5, 8, 10, 15, 20, 30]
INQ_5M_SWEEP = [10, 20, 30, 50, 100]
FAIL_5M_SWEEP = [3, 5, 8, 10]
ABUSE_FAIL_5M_SWEEP = [2, 3, 5, 8]
AMT_5M_LAK_SWEEP = [200_000_000, 500_000_000, 1_000_000_000, 2_000_000_000, 5_000_000_000]
NIGHT_LAK_SWEEP = [50_000_000, 100_000_000, 200_000_000]
NIGHT_THB_SWEEP = [100_000, 200_000, 500_000]
NIGHT_USD_SWEEP = [5_000, 10_000, 25_000]
LAW_BLOCKED_SWEEP = [1]
ATO_RATIO_SPECS = [
    ("10x_ge20M", 10, 20_000_000),
    ("10x_ge50M", 10, 50_000_000),
    ("20x_ge50M", 20, 50_000_000),
    ("10x_ge100M", 10, 100_000_000),
    ("20x_ge100M", 20, 100_000_000),
]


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
    incomplete_dates = []
    verified_files = 0
    for ddir in day_dirs:
        date_str = ddir.name
        day_meta = None
        day_json = ddir / "day.json"
        if day_json.exists():
            day_meta = json.loads(day_json.read_text(encoding="utf-8"))
        else:
            incomplete_dates.append(date_str)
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
    return request_meta, sorted(files_by_day), files_by_day, sorted(truncated_dates), incomplete_dates, verified_files


def iter_tsv_rows(paths):
    for p in paths:
        with p.open("r", encoding="utf-8", newline="") as f:
            reader = csv.DictReader(f, delimiter="\t")
            for row in reader:
                yield row


def hash_entity(prefix: str, member: str, account: str) -> str:
    return hashlib.blake2b(f"{prefix}|{member}|{account}".encode("utf-8"), digest_size=10).hexdigest()


class SweepTracker:
    """Tracks raw alerts, 15-min episode-deduped alerts, distinct entities, and top-3 hub share."""

    def __init__(self, thresholds, cooldown_sec=EPISODE_COOLDOWN_SEC):
        self.thresholds = list(thresholds)
        self.cooldown_sec = cooldown_sec
        self.raw_by_day = {th: Counter() for th in self.thresholds}
        self.ep_by_day = {th: Counter() for th in self.thresholds}
        self.entities_by_day = {th: defaultdict(set) for th in self.thresholds}
        self.entity_raw_total = {th: Counter() for th in self.thresholds}
        self.last_ep_epoch = {th: {} for th in self.thresholds}

    def record(self, day_str, epoch_s, value, entity_key):
        for th in self.thresholds:
            if value >= th:
                self.raw_by_day[th][day_str] += 1
                self.entities_by_day[th][day_str].add(entity_key)
                self.entity_raw_total[th][entity_key] += 1
                last_t = self.last_ep_epoch[th].get(entity_key)
                if last_t is None or (epoch_s - last_t) >= self.cooldown_sec:
                    self.ep_by_day[th][day_str] += 1
                    self.last_ep_epoch[th][entity_key] = epoch_s

    def prune(self, cutoff_epoch):
        for th in self.thresholds:
            m = self.last_ep_epoch[th]
            dead = [k for k, t in m.items() if t < cutoff_epoch]
            for k in dead:
                del m[k]

    def summarize(self, draft_days, holdout_days):
        out = []
        for th in self.thresholds:
            def split_stats(days_list):
                if not days_list:
                    return {
                        "days": 0, "totalAlerts": 0, "meanAlertsPerDay": 0.0, "maxAlertsPerDay": 0,
                        "totalEpisodes": 0, "meanEpisodesPerDay": 0.0, "maxEpisodesPerDay": 0,
                        "meanEntitiesPerDay": 0.0,
                    }
                raws = [self.raw_by_day[th].get(d, 0) for d in days_list]
                eps = [self.ep_by_day[th].get(d, 0) for d in days_list]
                ents = [len(self.entities_by_day[th].get(d, ())) for d in days_list]
                n = len(days_list)
                return {
                    "days": n,
                    "totalAlerts": sum(raws),
                    "meanAlertsPerDay": round(sum(raws) / n, 2),
                    "maxAlertsPerDay": max(raws),
                    "totalEpisodes": sum(eps),
                    "meanEpisodesPerDay": round(sum(eps) / n, 2),
                    "maxEpisodesPerDay": max(eps),
                    "meanEntitiesPerDay": round(sum(ents) / n, 2),
                }
            tot_raw = sum(self.entity_raw_total[th].values())
            top3 = sum(c for _, c in self.entity_raw_total[th].most_common(3))
            top3_pct = round(100.0 * top3 / tot_raw, 1) if tot_raw else 0.0
            out.append({
                "threshold": th,
                "distinctEntitiesTotal": len(self.entity_raw_total[th]),
                "top3EntitiesSharePct": top3_pct,
                "draft": split_stats(draft_days),
                "holdout": split_stats(holdout_days),
            })
        return out


def pick_candidate_threshold(sweep_rows, target_episodes_per_day):
    """Select smallest threshold whose draft meanEpisodesPerDay <= target (fallback highest)."""
    if not sweep_rows:
        return None
    for item in sweep_rows:
        if item["draft"]["meanEpisodesPerDay"] <= target_episodes_per_day:
            return item
    return sweep_rows[-1]


def analyze(export_dir: Path, member_override, draft_days_arg, target_alerts_per_day, verify_hashes):
    request_meta, dates, files_by_day, truncated_dates, incomplete_dates, verified_files = discover_export(
        export_dir, verify_hashes
    )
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
    holdout_set = set(holdout_days)
    valid_days_set = set(dates)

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
    daily_inquiry_counts = Counter()
    hourly_transfer_counts = Counter()
    minute_transfer_counts = Counter()
    amount_by_ccy = defaultdict(Reservoir)
    lak_band = {"below1000": 0, "in1000to200M": 0, "above200M": 0, "nonLakOrNull": 0}
    latency_ms = Reservoir()

    # Compact per-sender Draft LAK amount samples for ATO holdout evaluation (bounded memory)
    sender_draft_samples = {}  # s_hash -> [n_seen, [int_lak_values...]]
    sender_draft_medians = {}  # Built once when transitioning from draft to holdout
    ato_rng = random.Random(20261224)
    ato_ep_by_day = {name: Counter() for name, _, _ in ATO_RATIO_SPECS}
    ato_raw_by_day = {name: Counter() for name, _, _ in ATO_RATIO_SPECS}
    ato_ents_by_day = {name: defaultdict(set) for name, _, _ in ATO_RATIO_SPECS}
    ato_last_ep = {name: {} for name, _, _ in ATO_RATIO_SPECS}
    ato_evaluated_holdout_tx = 0

    # Sliding windows persisted across day boundaries and pruned daily
    s_60 = defaultdict(deque)
    s_300 = defaultdict(deque)
    s_amt_300 = defaultdict(deque)
    s_amt_sum = defaultdict(Decimal)
    s_fanout_300 = defaultdict(deque)
    s_fanout_300_cnt = defaultdict(Counter)
    s_fanout_p2p_300 = defaultdict(deque)
    s_fanout_p2p_300_cnt = defaultdict(Counter)
    s_fanout_3600 = defaultdict(deque)
    s_fanout_3600_cnt = defaultdict(Counter)
    r_fanin_3600 = defaultdict(deque)
    r_fanin_3600_cnt = defaultdict(Counter)
    r_fanin_p2p_3600 = defaultdict(deque)
    r_fanin_p2p_3600_cnt = defaultdict(Counter)
    s_fail_300 = defaultdict(deque)
    s_abuse_fail_300 = defaultdict(deque)
    inq_300 = defaultdict(deque)

    dist_r002 = Reservoir()
    dist_r014 = Reservoir()
    dist_amt_5m = Reservoir()
    dist_fanout_5m = Reservoir()
    dist_fanout_p2p_5m = Reservoir()
    dist_fanout_60m = Reservoir()
    dist_fanin_60m = Reservoir()
    dist_fanin_p2p_60m = Reservoir()
    dist_fail_5m = Reservoir()
    dist_abuse_fail_5m = Reservoir()
    dist_night_lak = Reservoir()
    dist_inq_5m = Reservoir()

    sw_r002 = SweepTracker(R002_SWEEP)
    sw_r014 = SweepTracker(R014_SWEEP)
    sw_amt_5m = SweepTracker(AMT_5M_LAK_SWEEP)
    sw_fanout_5m = SweepTracker(FANOUT_5M_SWEEP)
    sw_fanout_p2p_5m = SweepTracker(FANOUT_P2P_5M_SWEEP)
    sw_fanout_60m = SweepTracker(FANOUT_60M_SWEEP)
    sw_fanin_60m = SweepTracker(FANIN_60M_SWEEP)
    sw_fanin_p2p_60m = SweepTracker(FANIN_P2P_60M_SWEEP)
    sw_fail_5m = SweepTracker(FAIL_5M_SWEEP)
    sw_abuse_fail_5m = SweepTracker(ABUSE_FAIL_5M_SWEEP)
    sw_law_blocked = SweepTracker(LAW_BLOCKED_SWEEP)
    sw_night_lak = SweepTracker(NIGHT_LAK_SWEEP)
    sw_night_thb = SweepTracker(NIGHT_THB_SWEEP)
    sw_night_usd = SweepTracker(NIGHT_USD_SWEEP)
    sw_inq_5m = SweepTracker(INQ_5M_SWEEP)

    all_trackers = (
        sw_r002, sw_r014, sw_amt_5m, sw_fanout_5m, sw_fanout_p2p_5m, sw_fanout_60m,
        sw_fanin_60m, sw_fanin_p2p_60m, sw_fail_5m, sw_abuse_fail_5m, sw_law_blocked,
        sw_night_lak, sw_night_thb, sw_night_usd, sw_inq_5m,
    )

    dominant_result = None
    medians_frozen = False

    def prune_stale(cutoff_epoch):
        for store in (s_60, s_300, s_fail_300, s_abuse_fail_300, inq_300):
            dead = [k for k, dq in store.items() if not dq or dq[-1] < cutoff_epoch]
            for k in dead:
                del store[k]
        dead_a = [k for k, dq in s_amt_300.items() if not dq or dq[-1][0] < cutoff_epoch]
        for k in dead_a:
            del s_amt_300[k]
            s_amt_sum.pop(k, None)
        for dq_map, cnt_map in (
            (s_fanout_300, s_fanout_300_cnt),
            (s_fanout_p2p_300, s_fanout_p2p_300_cnt),
            (s_fanout_3600, s_fanout_3600_cnt),
            (r_fanin_3600, r_fanin_3600_cnt),
            (r_fanin_p2p_3600, r_fanin_p2p_3600_cnt),
        ):
            dead_g = [k for k, dq in dq_map.items() if not dq or dq[-1][0] < cutoff_epoch]
            for k in dead_g:
                del dq_map[k]
                cnt_map.pop(k, None)
        for tr in all_trackers:
            tr.prune(cutoff_epoch)

    for date_str in dates:
        if not medians_frozen and date_str in holdout_set:
            for sh, (n_seen, vals) in sender_draft_samples.items():
                if n_seen >= 3 and vals:
                    vals.sort()
                    med = vals[len(vals) // 2]
                    if med > 0:
                        sender_draft_medians[sh] = med
            sender_draft_samples.clear()
            medians_frozen = True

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
                amt_thb = None
                amt_usd = None
                ccy_up = ccy.upper()
                if amt is not None:
                    amount_by_ccy[ccy].add(amt)
                    if ccy_up in ("LAK", "418"):
                        amt_lak = amt
                        if amt < Decimal("1000"):
                            lak_band["below1000"] += 1
                        elif amt <= Decimal("200000000"):
                            lak_band["in1000to200M"] += 1
                        else:
                            lak_band["above200M"] += 1
                    else:
                        lak_band["nonLakOrNull"] += 1
                        if ccy_up in ("THB", "764"):
                            amt_thb = amt
                        elif ccy_up in ("USD", "840"):
                            amt_usd = amt
                else:
                    lak_band["nonLakOrNull"] += 1

                fm = clean_val(row.get("frommember")) or ""
                fa = clean_val(row.get("fromaccount")) or ""
                tm = clean_val(row.get("tomember")) or ""
                ta = clean_val(row.get("toaccount")) or ""
                s_hash = hash_entity("S", fm, fa) if (fm and fa) else None
                r_hash = hash_entity("R", tm, ta) if (tm and ta) else None
                is_p2p = qrtype == "NULL"
                epoch_s = int(tx_dt.replace(tzinfo=dt.timezone(dt.timedelta(hours=7))).timestamp())
                day_transfer_events.append((epoch_s, tx_day, tx_dt.hour, s_hash, r_hash, amt_lak, amt_thb, amt_usd, res, is_p2p))

        if dominant_result is None and day_result_counts:
            dominant_result = day_result_counts.most_common(1)[0][0]
        day_transfer_events.sort(key=lambda e: e[0])

        last_epoch = None
        for epoch_s, tx_day, hour, s_hash, r_hash, amt_lak, amt_thb, amt_usd, res, is_p2p in day_transfer_events:
            last_epoch = epoch_s
            in_window = tx_day in valid_days_set

            if s_hash is not None:
                # 21-day Draft baseline collection & Holdout ATO evaluation
                if amt_lak is not None and amt_lak > 0:
                    lak_int = int(amt_lak)
                    if tx_day in draft_set and not medians_frozen:
                        entry = sender_draft_samples.get(s_hash)
                        if entry is None:
                            sender_draft_samples[s_hash] = [1, [lak_int]]
                        else:
                            entry[0] += 1
                            if len(entry[1]) < SENDER_BASELINE_CAP:
                                entry[1].append(lak_int)
                            else:
                                j = ato_rng.randrange(entry[0])
                                if j < SENDER_BASELINE_CAP:
                                    entry[1][j] = lak_int
                    elif tx_day in holdout_set and s_hash in sender_draft_medians:
                        ato_evaluated_holdout_tx += 1
                        med = sender_draft_medians[s_hash]
                        for spec_name, ratio_req, min_lak in ATO_RATIO_SPECS:
                            if lak_int >= min_lak and lak_int >= med * ratio_req:
                                ato_raw_by_day[spec_name][tx_day] += 1
                                ato_ents_by_day[spec_name][tx_day].add(s_hash)
                                lt = ato_last_ep[spec_name].get(s_hash)
                                if lt is None or (epoch_s - lt) >= EPISODE_COOLDOWN_SEC:
                                    ato_ep_by_day[spec_name][tx_day] += 1
                                    ato_last_ep[spec_name][s_hash] = epoch_s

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
                    sw_r002.record(tx_day, epoch_s, c60, s_hash)
                    sw_r014.record(tx_day, epoch_s, c300, s_hash)

                if amt_lak is not None:
                    dqa = s_amt_300[s_hash]
                    dqa.append((epoch_s, amt_lak))
                    s_amt_sum[s_hash] += amt_lak
                    while dqa and epoch_s - dqa[0][0] > 300:
                        _, old_a = dqa.popleft()
                        s_amt_sum[s_hash] -= old_a
                    if in_window:
                        dist_amt_5m.add(s_amt_sum[s_hash])
                        sw_amt_5m.record(tx_day, epoch_s, int(s_amt_sum[s_hash]), s_hash)
                        if 0 <= hour < 5:
                            dist_night_lak.add(amt_lak)
                            sw_night_lak.record(tx_day, epoch_s, int(amt_lak), s_hash)
                if in_window and 0 <= hour < 5:
                    if amt_thb is not None:
                        sw_night_thb.record(tx_day, epoch_s, int(amt_thb), s_hash)
                    if amt_usd is not None:
                        sw_night_usd.record(tx_day, epoch_s, int(amt_usd), s_hash)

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
                        sw_fanout_5m.record(tx_day, epoch_s, len(cf5), s_hash)
                        sw_fanout_60m.record(tx_day, epoch_s, len(cf60), s_hash)

                    if is_p2p:
                        dqfp = s_fanout_p2p_300[s_hash]
                        cfp = s_fanout_p2p_300_cnt[s_hash]
                        dqfp.append((epoch_s, r_hash))
                        cfp[r_hash] += 1
                        while dqfp and epoch_s - dqfp[0][0] > 300:
                            _, old_r = dqfp.popleft()
                            cfp[old_r] -= 1
                            if cfp[old_r] <= 0:
                                del cfp[old_r]
                        if in_window:
                            dist_fanout_p2p_5m.add(len(cfp))
                            sw_fanout_p2p_5m.record(tx_day, epoch_s, len(cfp), s_hash)

                if res == "ACCOUNT_BLOCKED_BY_LAW" and in_window:
                    sw_law_blocked.record(tx_day, epoch_s, 1, s_hash)

                if dominant_result is not None and res != dominant_result:
                    dqfl = s_fail_300[s_hash]
                    dqfl.append(epoch_s)
                    while dqfl and epoch_s - dqfl[0] > 300:
                        dqfl.popleft()
                    if in_window:
                        dist_fail_5m.add(len(dqfl))
                        sw_fail_5m.record(tx_day, epoch_s, len(dqfl), s_hash)

                    if res in ABUSE_RESULTS:
                        dqab = s_abuse_fail_300[s_hash]
                        dqab.append(epoch_s)
                        while dqab and epoch_s - dqab[0] > 300:
                            dqab.popleft()
                        if in_window:
                            dist_abuse_fail_5m.add(len(dqab))
                            sw_abuse_fail_5m.record(tx_day, epoch_s, len(dqab), s_hash)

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
                    sw_fanin_60m.record(tx_day, epoch_s, len(cin), r_hash)

                if is_p2p:
                    dqip = r_fanin_p2p_3600[r_hash]
                    cip = r_fanin_p2p_3600_cnt[r_hash]
                    dqip.append((epoch_s, s_hash))
                    cip[s_hash] += 1
                    while dqip and epoch_s - dqip[0][0] > 3600:
                        _, old_s = dqip.popleft()
                        cip[old_s] -= 1
                        if cip[old_s] <= 0:
                            del cip[old_s]
                    if in_window:
                        dist_fanin_p2p_60m.add(len(cip))
                        sw_fanin_p2p_60m.record(tx_day, epoch_s, len(cip), r_hash)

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
                inq_day = req_dt.date().isoformat()
                if inq_day in valid_days_set:
                    daily_inquiry_counts[inq_day] += 1
                fm = clean_val(row.get("frommember")) or ""
                fa = clean_val(row.get("fromaccount")) or ""
                s_hash = hash_entity("S", fm, fa) if (fm and fa) else None
                if s_hash is not None:
                    epoch_s = int(req_dt.replace(tzinfo=dt.timezone(dt.timedelta(hours=7))).timestamp())
                    day_inquiry_events.append((epoch_s, inq_day, s_hash))

        day_inquiry_events.sort(key=lambda e: e[0])
        for epoch_s, inq_day, s_hash in day_inquiry_events:
            dq = inq_300[s_hash]
            dq.append(epoch_s)
            while dq and epoch_s - dq[0] > 300:
                dq.popleft()
            if inq_day in valid_days_set:
                dist_inq_5m.add(len(dq))
                sw_inq_5m.record(inq_day, epoch_s, len(dq), s_hash)

        prev_transfer_keys = curr_transfer_keys
        prev_inquiry_keys = curr_inquiry_keys
        if last_epoch is not None:
            prune_stale(last_epoch - 3600)

    sweeps = {
        "R002_sender_60s": sw_r002.summarize(draft_days, holdout_days),
        "R014_sender_300s": sw_r014.summarize(draft_days, holdout_days),
        "CAND_LAW_BLOCKED": sw_law_blocked.summarize(draft_days, holdout_days),
        "CAND_ABUSE_FAIL_5M": sw_abuse_fail_5m.summarize(draft_days, holdout_days),
        "CAND_FAIL_BURST_5M": sw_fail_5m.summarize(draft_days, holdout_days),
        "CAND_NIGHT_HIGHVAL_LAK": sw_night_lak.summarize(draft_days, holdout_days),
        "CAND_NIGHT_HIGHVAL_THB": sw_night_thb.summarize(draft_days, holdout_days),
        "CAND_NIGHT_HIGHVAL_USD": sw_night_usd.summarize(draft_days, holdout_days),
        "CAND_AMT_5M_LAK": sw_amt_5m.summarize(draft_days, holdout_days),
        "CAND_FANOUT_P2P_5M": sw_fanout_p2p_5m.summarize(draft_days, holdout_days),
        "CAND_FANIN_P2P_60M": sw_fanin_p2p_60m.summarize(draft_days, holdout_days),
        "CAND_FANOUT_5M": sw_fanout_5m.summarize(draft_days, holdout_days),
        "CAND_FANOUT_60M": sw_fanout_60m.summarize(draft_days, holdout_days),
        "CAND_FANIN_60M": sw_fanin_60m.summarize(draft_days, holdout_days),
        "CAND_INQ_PROBE_5M": sw_inq_5m.summarize(draft_days, holdout_days),
    }

    ato_summary = {
        "draftSendersWithBaselineGe3Tx": len(sender_draft_medians),
        "holdoutTxWithBaseline": ato_evaluated_holdout_tx,
        "holdoutDays": len(holdout_days),
        "sweeps": [],
    }
    for spec_name, ratio_req, min_lak in ATO_RATIO_SPECS:
        hn = len(holdout_days)
        raws = [ato_raw_by_day[spec_name].get(d, 0) for d in holdout_days]
        eps = [ato_ep_by_day[spec_name].get(d, 0) for d in holdout_days]
        ents = [len(ato_ents_by_day[spec_name].get(d, ())) for d in holdout_days]
        ato_summary["sweeps"].append({
            "spec": spec_name,
            "ratio": ratio_req,
            "minLak": min_lak,
            "holdoutTotalAlerts": sum(raws),
            "holdoutMeanEpisodesPerDay": round(sum(eps) / hn, 2) if hn else 0.0,
            "holdoutMaxEpisodesPerDay": max(eps) if eps else 0,
            "holdoutMeanEntitiesPerDay": round(sum(ents) / hn, 2) if hn else 0.0,
        })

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
        "incompleteDatesWithoutDayJson": incomplete_dates,
        "hashVerifiedFiles": verified_files,
        "dataCompletenessWarning": (
            "TRUNCATED_INPUT_SAMPLE_NOT_COMPLETE_HISTORY" if truncated_dates
            else ("INCOMPLETE_DAYS_PRESENT_WAIT_FOR_EXPORT_FINISH" if incomplete_dates
                  else "NO_EXPORT_TRUNCATION_BUT_SOURCE_RETENTION_UNVERIFIED")
        ),
        "rowCounts": {
            "rawByTable": dict(raw_table_counts),
            "uniqueTransfersByPK": unique_transfers,
            "transferCurrentHistOverlap": transfer_overlap,
            "uniqueInquiriesByPK": unique_inquiries,
            "inquiryCurrentHistOverlap": inquiry_overlap,
        },
        "fieldNonEmptyCounts": {t: dict(field_non_empty[t]) for t in TABLES},
        "categoricalDistributions": {
            "result": dict(result_counts.most_common(35)),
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
            "dailyInquiries": {d: daily_inquiry_counts.get(d, 0) for d in dates},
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
            "CAND_FANOUT_P2P_5M": dist_fanout_p2p_5m.summary(),
            "CAND_FANOUT_60M": dist_fanout_60m.summary(),
            "CAND_FANIN_60M": dist_fanin_60m.summary(),
            "CAND_FANIN_P2P_60M": dist_fanin_p2p_60m.summary(),
            "CAND_INQ_PROBE_5M": dist_inq_5m.summary(),
            "CAND_FAIL_BURST_5M": dist_fail_5m.summary(),
            "CAND_ABUSE_FAIL_5M": dist_abuse_fail_5m.summary(),
            "CAND_NIGHT_HIGHVAL_LAK": dist_night_lak.summary(as_str=True),
        },
        "episodeCooldownSeconds": EPISODE_COOLDOWN_SEC,
        "thresholdSweeps": sweeps,
        "atoHoldoutBaselineSweeps": ato_summary,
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

    rule_defs = [
        ("R002", "R002_sender_60s", "IMPLEMENTED_IN_SENDER_FREQUENCY_GO", 60, "Sender velocity in 60s (UTC+7 txtime, distinct id+requesttime; pair with 15m cooldown + hub allowlist)"),
        ("R014", "R014_sender_300s", "IMPLEMENTED_IN_SENDER_FREQUENCY_GO", 300, "Sender velocity in 300s (UTC+7 txtime, distinct id+requesttime; pair with 15m cooldown + hub allowlist)"),
        ("CAND-LAW-BLOCKED", "CAND_LAW_BLOCKED", "NEW_HIGH_SIGNAL_COMPLIANCE_RULE", 0, "Transfer touching result=ACCOUNT_BLOCKED_BY_LAW"),
        ("CAND-ABUSE-FAIL-5M", "CAND_ABUSE_FAIL_5M", "NEW_RULE_SECURITY_FAILURES_ONLY", 300, "Account/limit abuse failures in 300s (EXCEED_LITMIT/CLOSED/MAX_BAL/LAW_BLOCKED; excludes TEMPORARY_DOWN)"),
        ("CAND-NIGHT-HIGHVAL-LAK", "CAND_NIGHT_HIGHVAL_LAK", "NEW_RULE_OFF_HOURS_HIGH_VALUE", 0, "Off-hours (00:00-05:00 UTC+7) high-value LAK transfer"),
        ("CAND-NIGHT-HIGHVAL-THB", "CAND_NIGHT_HIGHVAL_THB", "NEW_RULE_OFF_HOURS_HIGH_VALUE", 0, "Off-hours (00:00-05:00 UTC+7) high-value THB transfer"),
        ("CAND-NIGHT-HIGHVAL-USD", "CAND_NIGHT_HIGHVAL_USD", "NEW_RULE_OFF_HOURS_HIGH_VALUE", 0, "Off-hours (00:00-05:00 UTC+7) high-value USD transfer"),
        ("CAND-AMT-5M", "CAND_AMT_5M_LAK", "NEW_RULE_RAPID_CUMULATIVE_LAK", 300, "Cumulative LAK transfer amount per sender in 300s"),
        ("CAND-FANOUT-P2P-5M", "CAND_FANOUT_P2P_5M", "NEW_RULE_P2P_MULE_SPRAYING", 300, "Distinct P2P (qrtype=NULL) receivers per sender in 300s"),
        ("CAND-FANIN-P2P-60M", "CAND_FANIN_P2P_60M", "NEW_RULE_P2P_COLLECTION_MULE", 3600, "Distinct senders paying one P2P (qrtype=NULL) receiver in 3600s"),
        ("CAND-FANOUT-5M", "CAND_FANOUT_5M", "NEW_RULE_ALL_RECEIVERS_SPRAYING", 300, "Distinct receivers (all qrtype) per sender in 300s"),
        ("CAND-FANIN-60M", "CAND_FANIN_60M", "NEW_RULE_ALL_RECEIVERS_COLLECTION", 3600, "Distinct senders paying one receiver (all qrtype) in 3600s"),
        ("CAND-INQ-PROBE-5M", "CAND_INQ_PROBE_5M", "NEW_RULE_INQUIRY_PROBING", 300, "Inquiry burst per sender in 300s (requires merchant/API allowlist)"),
    ]

    candidate_rules = []
    for rid, skey, status, win, desc in rule_defs:
        ev = picks.get(skey)
        th = r002_val if rid == "R002" else (r014_val if rid == "R014" else (ev["threshold"] if ev else None))
        candidate_rules.append({
            "id": rid,
            "coreStatus": status,
            "description": desc,
            "windowSeconds": win,
            "episodeCooldownSeconds": EPISODE_COOLDOWN_SEC,
            "suggestedReviewThreshold": th,
            "evidence": ev,
        })

    drafts = {
        "contract": "lmps-candidate-rule-drafts-v2",
        "generatedAtUtc": report["generatedAtUtc"],
        "targetEpisodesPerDayUsedForSuggestion": target_alerts_per_day,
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
        "candidateRules": candidate_rules,
        "atoHoldoutBaselineSweeps": ato_summary,
    }

    md_lines = [
        f"# 30-Day MariaDB TSV Analysis Summary v2 ({selected_member})",
        "",
        f"- **Date Range (UTC+7):** `{dates[0]}` → `{dates[-1]}` (`{len(dates)}` days; Draft `{len(draft_days)}`d / Holdout `{len(holdout_days)}`d)",
        f"- **Truncated Dates:** `{len(truncated_dates)}` | **Incomplete Days:** `{len(incomplete_dates)}` ({report['dataCompletenessWarning']})",
        f"- **Unique Transfers:** `{unique_transfers:,}` (overlap: `{transfer_overlap:,}`) | **Unique Inquiries:** `{unique_inquiries:,}` (overlap: `{inquiry_overlap:,}`)",
        f"- **Peak Transfer Rate:** `{peak_tpm:,}` tx/min (`{report['trafficProfile']['impliedPeakTps']}` tx/sec)",
        f"- **Episode Cooldown:** `{EPISODE_COOLDOWN_SEC}s` (15m per entity) | **Safety:** `POLICY=NONE`, `scoringEnabled=false`, `blockingEnabled=false`",
        "",
        "## Suggested Review Thresholds (15-min Episode-Deduped, Target <= " + str(target_alerts_per_day) + " episodes/day on Draft)",
        "",
        "| Rule ID | Threshold | Draft Ep/Day (Max) | Holdout Ep/Day (Max) | Draft Entities/Day | Top-3 Hub Share |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for cr in candidate_rules:
        ev = cr["evidence"]
        if ev:
            d_str = f"{ev['draft']['meanEpisodesPerDay']} ({ev['draft']['maxEpisodesPerDay']})"
            h_str = f"{ev['holdout']['meanEpisodesPerDay']} ({ev['holdout']['maxEpisodesPerDay']})"
            e_str = f"{ev['draft']['meanEntitiesPerDay']}"
            hub_str = f"{ev['top3EntitiesSharePct']}%"
        else:
            d_str = h_str = e_str = hub_str = "N/A"
        md_lines.append(f"| `{cr['id']}` | `{cr['suggestedReviewThreshold']}` | {d_str} | {h_str} | {e_str} | {hub_str} |")

    md_lines.append("")
    md_lines.append(f"## ATO Baseline Deviation on Holdout ({ato_summary['draftSendersWithBaselineGe3Tx']:,} senders with >=3 draft tx, {ato_summary['holdoutTxWithBaseline']:,} holdout tx)")
    md_lines.append("")
    md_lines.append("| Spec | Holdout Ep/Day (Max) | Holdout Entities/Day |")
    md_lines.append("|---|---:|---:|")
    for item in ato_summary["sweeps"]:
        md_lines.append(f"| `{item['spec']}` | {item['holdoutMeanEpisodesPerDay']} ({item['holdoutMaxEpisodesPerDay']}) | {item['holdoutMeanEntitiesPerDay']} |")
    md_lines.append("")
    md_lines.append("> Zero PII is included in this summary. Return `safe-analysis-summary.md`, `safe-analysis-report.json`, and `candidate-rule-drafts.json` to finalize rules.")

    return report, drafts, "\n".join(md_lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--export-dir", required=True, help="Path to mariadb-paged30.* or mariadb-review30.* directory")
    parser.add_argument("--output-dir", help="Private output directory for reports (default: <export-dir>/analysis-<utc>)")
    parser.add_argument("--member", help="Member code override (defaults to request.json selectedMember)")
    parser.add_argument("--draft-days", type=int, help="Number of earliest days for draft calibration (default 21 for 30d)")
    parser.add_argument("--target-alerts-per-day", type=float, default=20.0, help="Target max mean episodes/day on draft split")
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
