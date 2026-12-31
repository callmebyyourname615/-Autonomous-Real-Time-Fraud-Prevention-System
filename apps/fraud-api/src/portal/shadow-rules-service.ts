import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { spawn } from "node:child_process";
import { resolve } from "node:path";
import { readShadowAlertDecisionEvidence } from "./shadow-alert-evidence";
import { readShadowAlertDecisionScore } from "./shadow-alert-score";

export type PortalRuleCatalogEntry = {
  id: string;
  name: string;
  wave: "WAVE1" | "WAVE2" | "WAVE3" | "BLOCKED";
  status: "SHADOW_LOCKED" | "UNAVAILABLE_DATA_BLOCKED";
  dataSource: string;
  summary: string;
};

// Complete 58 official Plan rules (R001-R050 + C001-C008): 41 calibrated & locked in Core, 17 explicitly blocked on external feeds.
const OFFICIAL_58_RULES: PortalRuleCatalogEntry[] = [
  { id: "R001", name: "Destination blocklist", wave: "BLOCKED", status: "UNAVAILABLE_DATA_BLOCKED", dataSource: "Member blocklist feed", summary: "Requires member-authoritative blocklist with effective dates." },
  { id: "R002", name: "Transfer count in 1 minute", wave: "WAVE1", status: "SHADOW_LOCKED", dataSource: "MariaDB transfer", summary: "Sender >= 8 tx/60s (+50) or >= 15 tx/60s (solo 100); verified on 22.39M rows." },
  { id: "R003", name: "Large transfer to new recipient", wave: "WAVE1", status: "SHADOW_LOCKED", dataSource: "MariaDB transfer + 21d baseline", summary: "Unseen recipient pair combined into C002 & R038." },
  { id: "R004", name: "Distinct P2P senders in 60m", wave: "WAVE1", status: "SHADOW_LOCKED", dataSource: "MariaDB transfer (qrtype=NULL)", summary: ">= 15 distinct P2P senders to one receiver in 60m (+80 / C001)." },
  { id: "R005", name: "Unusual amount vs baseline", wave: "WAVE1", status: "SHADOW_LOCKED", dataSource: "MariaDB transfer + 21d median", summary: ">= 20x frozen 21-day sender median & >= 100M LAK (combined in C002)." },
  { id: "R006", name: "Rapid outflow after inflow", wave: "WAVE2", status: "SHADOW_LOCKED", dataSource: "MariaDB transfer", summary: ">= 100M LAK inflow followed by >= 85% outflow within 15m." },
  { id: "R007", name: "Unusual frequency vs baseline", wave: "WAVE2", status: "SHADOW_LOCKED", dataSource: "MariaDB transfer + 21d baseline", summary: ">= 20 tx/60m and >= 15x frozen daily baseline." },
  { id: "R008", name: "Fraud connections", wave: "BLOCKED", status: "UNAVAILABLE_DATA_BLOCKED", dataSource: "Confirmed fraud labels", summary: "Requires confirmed bank fraud labels; zero labels available." },
  { id: "R009", name: "Source blocklist", wave: "BLOCKED", status: "UNAVAILABLE_DATA_BLOCKED", dataSource: "Member blocklist feed", summary: "Requires member-authoritative source blocklist." },
  { id: "R010", name: "Watchlist match", wave: "BLOCKED", status: "UNAVAILABLE_DATA_BLOCKED", dataSource: "Member watchlist feed", summary: "Requires governed member watchlist with effective dates." },
  { id: "R011", name: "Multiple fraud reports", wave: "BLOCKED", status: "UNAVAILABLE_DATA_BLOCKED", dataSource: "Member fraud reports", summary: "Requires verified member fraud report history." },
  { id: "R012", name: "Open fraud case", wave: "BLOCKED", status: "UNAVAILABLE_DATA_BLOCKED", dataSource: "Bank case system", summary: "Requires authoritative bank case ownership feed." },
  { id: "R013", name: "Prior suspension", wave: "BLOCKED", status: "UNAVAILABLE_DATA_BLOCKED", dataSource: "Bank suspension history", summary: "Requires member suspension authority feed." },
  { id: "R014", name: "Transfer count in 5 minutes", wave: "WAVE1", status: "SHADOW_LOCKED", dataSource: "MariaDB transfer", summary: "Sender >= 20 tx/300s (+50); combines with R002/R015." },
  { id: "R015", name: "Distinct recipients in 5m", wave: "WAVE1", status: "SHADOW_LOCKED", dataSource: "MariaDB transfer", summary: ">= 5 distinct P2P or >= 15 all recipients in 5m." },
  { id: "R016", name: "Frequent inquiries in 5m", wave: "WAVE3", status: "SHADOW_LOCKED", dataSource: "MariaDB inquiry", summary: ">= 120 inquiries/5m (+50) or >= 300 solo; calibrated on 30.02M inquiries." },
  { id: "R017", name: "Repeated security/abuse failures", wave: "WAVE1", status: "SHADOW_LOCKED", dataSource: "MariaDB transfer.result", summary: "ACCOUNT_BLOCKED_BY_LAW (solo 100) or >= 3/5 abuse fails in 5m (excludes TEMPORARY_DOWN/ITMX)." },
  { id: "R018", name: "Regular bot timing", wave: "WAVE2", status: "SHADOW_LOCKED", dataSource: "MariaDB transfer", summary: ">= 10 consecutive transfers in 10m with <= 1s interval jitter." },
  { id: "R019", name: "Cumulative 5m amount", wave: "WAVE1", status: "SHADOW_LOCKED", dataSource: "MariaDB transfer", summary: "Sender cumulative >= 2B LAK in 5m." },
  { id: "R020", name: "Concurrent overlapping payments", wave: "WAVE2", status: "SHADOW_LOCKED", dataSource: "MariaDB requesttime/responsetime", summary: ">= 3 overlapping active payments from same sender." },
  { id: "R021", name: "High outflow ratio in 60m", wave: "WAVE2", status: "SHADOW_LOCKED", dataSource: "MariaDB transfer", summary: ">= 100M LAK inflows (>= 2 tx) with >= 85% outflow ratio in 60m." },
  { id: "R022", name: "Multi-bank P2P senders", wave: "WAVE2", status: "SHADOW_LOCKED", dataSource: "MariaDB transfer", summary: "P2P receiver paid by >= 3 distinct source banks in 60m." },
  { id: "R023", name: "Rapid consolidation outflow", wave: "WAVE2", status: "SHADOW_LOCKED", dataSource: "MariaDB transfer", summary: ">= 5 senders in 60m consolidated into >= 50M LAK (>= 80%) single outflow." },
  { id: "R024", name: "Rapid distribution outflow", wave: "WAVE2", status: "SHADOW_LOCKED", dataSource: "MariaDB transfer", summary: ">= 50M LAK inflow split across >= 5 distinct recipients (>= 80%) in 60m." },
  { id: "R025", name: "High new-sender ratio", wave: "WAVE2", status: "SHADOW_LOCKED", dataSource: "MariaDB transfer + 21d baseline", summary: "P2P receiver with >= 8 senders in 60m where >= 80% are unseen." },
  { id: "R026", name: "Repeated turnover in 24h", wave: "WAVE2", status: "SHADOW_LOCKED", dataSource: "MariaDB transfer", summary: ">= 3 distinct high-outflow turnover episodes in 24h." },
  { id: "R027", name: "Dormant account reactivation", wave: "WAVE2", status: "SHADOW_LOCKED", dataSource: "MariaDB transfer", summary: ">= 14 days inactive followed by >= 50M LAK transfer." },
  { id: "R028", name: "Incoming value spike in 60m", wave: "WAVE2", status: "SHADOW_LOCKED", dataSource: "MariaDB transfer + 21d median", summary: ">= 100M LAK inflows in 60m and >= 20x frozen receiver median." },
  { id: "R029", name: "Off-hours high-value transfer", wave: "WAVE1", status: "SHADOW_LOCKED", dataSource: "MariaDB transfer (UTC+7)", summary: "00:00-05:00 UTC+7 >= 100M/200M LAK, >= 100k THB, or >= 5k USD." },
  { id: "R030", name: "Channel change", wave: "BLOCKED", status: "UNAVAILABLE_DATA_BLOCKED", dataSource: "transfer.fromchannel", summary: "Verified 100% NULL across all 22.39M BCEL transfers." },
  { id: "R031", name: "First cross-border transfer", wave: "BLOCKED", status: "UNAVAILABLE_DATA_BLOCKED", dataSource: "Corridor geography feed", summary: "Authoritative corridor/country mapping unavailable." },
  { id: "R032", name: "Sudden foreign currency change", wave: "WAVE2", status: "SHADOW_LOCKED", dataSource: "MariaDB transfer + 21d baseline", summary: "Single-currency sender suddenly sending >= 100k THB / 5k USD / 20k CNY." },
  { id: "R033", name: "Many new P2P recipients in 60m", wave: "WAVE2", status: "SHADOW_LOCKED", dataSource: "MariaDB transfer + 21d baseline", summary: ">= 10 unseen P2P recipients in 60m." },
  { id: "R034", name: "Shift from receiving to sending", wave: "WAVE2", status: "SHADOW_LOCKED", dataSource: "MariaDB transfer + 21d baseline", summary: "Receive-only draft account suddenly sends >= 50M LAK." },
  { id: "R035", name: "Amounts near regulatory limits", wave: "BLOCKED", status: "UNAVAILABLE_DATA_BLOCKED", dataSource: "Bank tier limits", summary: "Requires per-account bank/KYC limit schedule." },
  { id: "R036", name: "Repeated exact amounts in 10m", wave: "WAVE2", status: "SHADOW_LOCKED", dataSource: "MariaDB transfer", summary: ">= 4 identical transfers >= 5M LAK in 10m." },
  { id: "R037", name: "Similar amounts from several senders", wave: "WAVE2", status: "SHADOW_LOCKED", dataSource: "MariaDB transfer", summary: ">= 5 distinct senders paying within +/-5% (>= 5M LAK) in 60m." },
  { id: "R038", name: "Small test followed by large transfer", wave: "WAVE2", status: "SHADOW_LOCKED", dataSource: "MariaDB transfer", summary: "<= 20k LAK test followed by >= 100M LAK to same receiver within 30m." },
  { id: "R039", name: "Splitting across destination banks", wave: "WAVE2", status: "SHADOW_LOCKED", dataSource: "MariaDB transfer", summary: ">= 3 destination banks in 15m totaling >= 100M LAK." },
  { id: "R040", name: "Repeated splitting across days", wave: "WAVE2", status: "SHADOW_LOCKED", dataSource: "MariaDB transfer", summary: "R039 splitting repeated across >= 3 distinct days in 7d." },
  { id: "R041", name: "Circular flow (2-hop & 3-hop)", wave: "WAVE3", status: "SHADOW_LOCKED", dataSource: "Off-path transfer graph", summary: "A->B->A or A->B->C->A >= 5M LAK within 4h (excludes reversals)." },
  { id: "R042", name: "Multi-hop layering movement", wave: "WAVE3", status: "SHADOW_LOCKED", dataSource: "Off-path transfer graph", summary: ">= 3 distinct-account hops >= 5M LAK retaining >= 70% within 2h." },
  { id: "R043", name: "Shared fraud recipients", wave: "BLOCKED", status: "UNAVAILABLE_DATA_BLOCKED", dataSource: "Confirmed fraud labels", summary: "Requires confirmed fraud case graph." },
  { id: "R044", name: "Unusual dense group transfers", wave: "WAVE3", status: "SHADOW_LOCKED", dataSource: "Off-path daily 2-core graph", summary: "Directed 2-core >= 4 accounts, >= 6 edges, >= 50M LAK (eliminates merchant stars)." },
  { id: "R045", name: "Links to multiple fraud networks", wave: "BLOCKED", status: "UNAVAILABLE_DATA_BLOCKED", dataSource: "Confirmed fraud networks", summary: "Requires confirmed fraud network labels." },
  { id: "R046", name: "Inquiries across accounts in 5m", wave: "WAVE3", status: "SHADOW_LOCKED", dataSource: "MariaDB inquiry", summary: ">= 20 P2P or >= 150/300 all distinct target accounts in 5m." },
  { id: "R047", name: "Inquiry-to-transfer recipient mismatch", wave: "WAVE3", status: "SHADOW_LOCKED", dataSource: "MariaDB inquiry + transfer", summary: "Exact same-reference recipient tampering (4 hits / 22.38M matched pairs) + probed divert." },
  { id: "R048", name: "Repeated inquiry errors + outage guard", wave: "WAVE3", status: "SHADOW_LOCKED", dataSource: "MariaDB inquiry", summary: ">= 6/15 account-abuse inquiry errors in 5m with 60s bank-outage circuit breaker." },
  { id: "R049", name: "New device", wave: "BLOCKED", status: "UNAVAILABLE_DATA_BLOCKED", dataSource: "Member device feed", summary: "Member device identity feed unavailable in LMPS switch." },
  { id: "R050", name: "Authentication changes", wave: "BLOCKED", status: "UNAVAILABLE_DATA_BLOCKED", dataSource: "Member auth feed", summary: "Member password/MFA change feed unavailable in LMPS switch." },
  { id: "C001", name: "Mule consolidation & near-total outflow", wave: "WAVE2", status: "SHADOW_LOCKED", dataSource: "Composite (R004+R022+R021)", summary: "Multi-sender, multi-bank inflows + >= 85% outflow vs merchant baseline." },
  { id: "C002", name: "Night ATO + new recipient + amount spike", wave: "WAVE1", status: "SHADOW_LOCKED", dataSource: "Composite (R003+R005+R029)", summary: "Reduced 597/day ATO noise to 3.0/day (27 hits in 9d holdout)." },
  { id: "C003", name: "Small test + large transfer + watchlisted", wave: "BLOCKED", status: "UNAVAILABLE_DATA_BLOCKED", dataSource: "Composite + Watchlist", summary: "Awaiting member watchlist feed (R038+R003 already active in Wave 2)." },
  { id: "C004", name: "Rapid consolidation to risky network", wave: "BLOCKED", status: "UNAVAILABLE_DATA_BLOCKED", dataSource: "Composite + Fraud labels", summary: "Awaiting confirmed risky-network labels." },
  { id: "C005", name: "Split spray burst vs payroll", wave: "WAVE1", status: "SHADOW_LOCKED", dataSource: "Composite (R015+R002/R019/R039)", summary: "Rapid fan-out combined with velocity, volume, or multi-bank splitting." },
  { id: "C006", name: "Timed circular similar amounts", wave: "WAVE3", status: "SHADOW_LOCKED", dataSource: "Composite (R041 non-reversed)", summary: "2-hop/3-hop cycle within 60m, +/-10% similar amount, strictly excluding reversals." },
  { id: "C007", name: "Dormant inflow & rapid redistribution", wave: "WAVE2", status: "SHADOW_LOCKED", dataSource: "Composite (R027+R028+R024)", summary: "Dormant account reactivation + incoming spike + multi-recipient dispersal." },
  { id: "C008", name: "New device + password change + high amount", wave: "BLOCKED", status: "UNAVAILABLE_DATA_BLOCKED", dataSource: "Composite + Device/Auth", summary: "Awaiting member device/auth feeds." },
];

export type ShadowWorkerBridgeConfig = {
  repoRoot: string;
  workerBin?: string;
  observationConfig?: string;
  adminDatabaseUrl?: string;
  runtimeDatabaseUrl?: string;
  lmpsEnv?: string;
};

export class ShadowRulesPortalService {
  constructor(private readonly cfg: ShadowWorkerBridgeConfig) {}

  private readJsonSafe(relPath: string): { raw: string; sha256: string; parsed: any } | null {
    const full = resolve(this.cfg.repoRoot, relPath);
    if (!existsSync(full)) return null;
    try {
      const raw = readFileSync(full, "utf8");
      const sha256 = createHash("sha256").update(raw).digest("hex");
      return { raw, sha256, parsed: JSON.parse(raw) };
    } catch {
      return null;
    }
  }

  getRulesCatalog() {
    const lockedCount = OFFICIAL_58_RULES.filter((r) => r.status === "SHADOW_LOCKED").length;
    return {
      contract: "lmps-portal-rules-catalog-v1",
      totalOfficialRules: OFFICIAL_58_RULES.length,
      runnableShadowRules: lockedCount,
      blockedRules: OFFICIAL_58_RULES.length - lockedCount,
      rules: OFFICIAL_58_RULES,
      scoringEnabled: false,
      dispatchEnabled: false,
      blockingEnabled: false,
      productionReady: false,
    };
  }

  getLockedPolicies() {
    const w2 = this.readJsonSafe("infra/wave2-bcel-policy.candidate.json");
    const w3 = this.readJsonSafe("infra/wave3-bcel-policy.candidate.json");
    const ev2 = this.readJsonSafe("Plan/evidence/2026-12-25-wave2-rules.json");
    const ev3 = this.readJsonSafe("Plan/evidence/2026-12-25-wave3-rules.json");
    const items = [];
    if (w2) {
      items.push({
        id: w2.parsed?.wave1?.version ?? "CAND-BCEL-W2",
        wave: "WAVE1_2",
        rulesCovered: 33,
        sha256: w2.sha256,
        purpose: w2.parsed?.wave1?.purpose ?? "CANDIDATE_REVIEW_ONLY",
        members: w2.parsed?.wave1?.members ?? [],
        policy: w2.parsed,
        backtestEvidence: ev2?.parsed?.targetWave2BacktestTuned ?? null,
      });
    }
    if (w3) {
      items.push({
        id: w3.parsed?.version ?? "CAND-BCEL-W3",
        wave: "WAVE3",
        rulesCovered: 8,
        sha256: w3.sha256,
        purpose: w3.parsed?.purpose ?? "CANDIDATE_REVIEW_ONLY",
        members: w3.parsed?.members ?? [],
        policy: w3.parsed,
        backtestEvidence: ev3?.parsed?.targetWave3V2Backtest ?? null,
      });
    }
    return {
      contract: "lmps-portal-policies-v1",
      totalLockedRules: 41,
      policies: items,
      alertMode: "HIGH_RISK_ALERT_ONLY",
      scoringEnabled: false,
      dispatchEnabled: false,
      blockingEnabled: false,
      productionReady: false,
    };
  }

  private cache = new Map<string, { at: number; value: any }>();
  private inflight = new Map<string, Promise<any>>();

  private async cached<T>(key: string, ttlMs: number, loader: () => Promise<T>, accept: (v: T) => boolean = () => true): Promise<T> {
    const hit = this.cache.get(key);
    if (hit && Date.now() - hit.at < ttlMs) return hit.value as T;
    const existing = this.inflight.get(key);
    if (existing) return existing as Promise<T>;
    const p = loader()
      .then((value) => {
        if (accept(value) || !hit) {
          this.cache.set(key, { at: Date.now(), value });
          return value;
        }
        // Keep last good snapshot on transient worker/DB hiccup so UI never swings to 0.
        this.cache.set(key, { at: Date.now(), value: hit.value });
        return hit.value as T;
      })
      .finally(() => {
        this.inflight.delete(key);
      });
    this.inflight.set(key, p);
    return p;
  }

  private runWorkerAction(action: string, extraEnv: Record<string, string>, useAdmin: boolean): Promise<any> {
    if (!this.cfg.workerBin || !this.cfg.observationConfig || !existsSync(this.cfg.workerBin)) {
      return Promise.resolve(null);
    }
    const effectiveAdmin = useAdmin || (!this.cfg.runtimeDatabaseUrl && Boolean(this.cfg.adminDatabaseUrl));
    const dbUrl = effectiveAdmin ? this.cfg.adminDatabaseUrl : this.cfg.runtimeDatabaseUrl;
    if (!dbUrl) return Promise.resolve(null);

    const env: NodeJS.ProcessEnv = {
      PATH: process.env.PATH ?? "",
      LMPS_ENV: this.cfg.lmpsEnv ?? "local",
      ...extraEnv,
    };
    if (effectiveAdmin) env.LMPS_OBSERVATION_ADMIN_DATABASE_URL = dbUrl;
    else env.LMPS_OBSERVATION_DATABASE_URL = dbUrl;

    return new Promise((resolveRun, rejectRun) => {
      const child = spawn(
        this.cfg.workerBin!,
        ["-observation-config", this.cfg.observationConfig!, "-observation-action", action],
        { env, stdio: ["ignore", "pipe", "pipe"] },
      );
      const chunks: Buffer[] = [];
      let size = 0;
      const timer = setTimeout(() => {
        child.kill();
        rejectRun(new Error("SHADOW_BRIDGE_TIMEOUT"));
      }, 8000);
      timer.unref();
      child.stdout.on("data", (d: Buffer) => {
        size += d.length;
        if (size <= 2 * 1024 * 1024) chunks.push(d);
      });
      child.stderr.resume();
      child.on("close", (code) => {
        clearTimeout(timer);
        if (code !== 0) return rejectRun(new Error("SHADOW_BRIDGE_UNAVAILABLE"));
        try {
          resolveRun(JSON.parse(Buffer.concat(chunks).toString("utf8")));
        } catch {
          rejectRun(new Error("SHADOW_BRIDGE_INVALID_JSON"));
        }
      });
    });
  }

  async getShadowStatus() {
    return this.cached(
      "shadow-status",
      8000,
      async () => {
        const live = await this.runWorkerAction("check-shadow-rules", {}, false).catch(() => null);
        if (live?.runtime) {
          return { contract: "lmps-shadow-rules-41-v1", state: "AVAILABLE", runtime: live.runtime };
        }
        return {
          contract: "lmps-shadow-rules-41-v1",
          state: "FACT_UNAVAILABLE",
          reason: "LIVE_SHADOW_DATABASE_NOT_ATTACHED",
          totalLockedRules: 41,
          alertMode: "HIGH_RISK_ALERT_ONLY",
          outboxDefaultState: "HELD_SHADOW",
          scoringEnabled: false,
          dispatchEnabled: false,
          blockingEnabled: false,
          productionReady: false,
        };
      },
      (v) => v.state === "AVAILABLE",
    );
  }

  async listShadowObservations(members: string[], limit = 100) {
    // Share one unified 200-row cache (1.5s TTL) so 2s real-time polling always gets fresh synced txns with 1 worker max.
    const raw = await this.cached(
      "shadow-obs:200",
      1500,
      async () => {
        const live = await this.runWorkerAction(
          "list-shadow-observations",
          { LMPS_SHADOW_OBS_LIMIT: "200" },
          false,
        ).catch(() => null);
        return Array.isArray(live?.result?.observations) ? (live.result.observations as any[]) : null;
      },
      (v) => Array.isArray(v),
    );
    if (!raw) {
      return {
        contract: "lmps-portal-stream-v1",
        state: "EMPTY",
        items: [] as any[],
        nextCursor: "cur-0",
        scoringEnabled: false,
        dispatchEnabled: false,
        blockingEnabled: false,
        productionReady: false,
      };
    }
    const isCrossBank = (from: unknown, to: unknown): boolean => {
      const f = String(from ?? "").trim().toUpperCase();
      const t = String(to ?? "").trim().toUpperCase();
      return f.length > 0 && t.length > 0 && f !== t;
    };
    const excluded = new Set(
      (process.env.LMPS_PORTAL_EXCLUDED_MEMBERS ?? "EASYTAX")
        .split(",")
        .map((s) => s.trim().toUpperCase())
        .filter(Boolean),
    );
    const memberUpper = new Set(members.map((m) => m.toUpperCase()));
    const scoped = raw
      .filter((r) => {
        const f = String(r.fromMember ?? "").trim().toUpperCase();
        const t = String(r.toMember ?? "").trim().toUpperCase();
        if (excluded.has(f) || excluded.has(t)) return false;
        return isCrossBank(f, t) && (memberUpper.has(f) || memberUpper.has(t));
      })
      .slice(0, limit);
    const latestId = scoped.length > 0 ? String(scoped[0].eventId ?? 0) : "0";
    return {
      contract: "lmps-portal-stream-v1",
      state: scoped.length > 0 ? "AVAILABLE" : "EMPTY",
      items: scoped,
      nextCursor: `cur-${latestId}`,
      scoringEnabled: false,
      dispatchEnabled: false,
      blockingEnabled: false,
      productionReady: false,
    };
  }

  async listShadowAlerts(members: string[], state = "ALL", limit = 50) {
    const raw = await this.cached(
      `shadow-alerts:${state}:${limit}`,
      8000,
      async () => {
        const live = await this.runWorkerAction(
          "list-shadow-alerts",
          { LMPS_SHADOW_ALERT_STATE: state, LMPS_SHADOW_ALERT_LIMIT: String(limit) },
          false,
        ).catch(() => null);
        return Array.isArray(live?.result?.alerts) ? (live.result.alerts as any[]) : null;
      },
      (v) => Array.isArray(v),
    );
    if (raw) {
      const excluded = new Set(
        (process.env.LMPS_PORTAL_EXCLUDED_MEMBERS ?? "EASYTAX")
          .split(",")
          .map((s) => s.trim().toUpperCase())
          .filter(Boolean),
      );
      const memberUpper = new Set(members.map((m) => m.toUpperCase()));
      const scoped = raw.filter((a) => {
        const f = String(a.from_member ?? "").trim().toUpperCase();
        const t = String(a.to_member ?? "").trim().toUpperCase();
        if (excluded.has(f) || excluded.has(t)) return false;
        if (f && t && f === t) return false;
        return memberUpper.has(f) || memberUpper.has(t);
      });
      return {
        contract: "lmps-portal-alerts-v1",
        state: scoped.length > 0 ? "AVAILABLE" : "EMPTY",
        alerts: scoped.map((alert) => ({
          ...alert,
          decision_score: readShadowAlertDecisionScore(alert.reason_codes),
          decision_evidence: readShadowAlertDecisionEvidence(alert.reason_codes, alert.matched_rules),
        })),
        alertMode: "HIGH_RISK_ALERT_ONLY",
        scoringEnabled: false,
        dispatchEnabled: false,
        blockingEnabled: false,
        productionReady: false,
      };
    }
    return {
      contract: "lmps-portal-alerts-v1",
      state: "EMPTY",
      reason: "LIVE_SHADOW_DATABASE_NOT_ATTACHED",
      alerts: [],
      alertMode: "HIGH_RISK_ALERT_ONLY",
      scoringEnabled: false,
      dispatchEnabled: false,
      blockingEnabled: false,
      productionReady: false,
    };
  }

  async reviewShadowAlert(alertId: string, nextState: string, reviewRef: string) {
    const res = await this.runWorkerAction(
      "review-shadow-alert",
      {
        LMPS_SHADOW_ALERT_ID: alertId,
        LMPS_SHADOW_NEXT_STATE: nextState,
        LMPS_SHADOW_REVIEW_REF: reviewRef,
      },
      true,
    );
    if (!res?.result) throw new Error("SHADOW_ALERT_REVIEW_UNAVAILABLE");
    return res.result;
  }

  async listDeliveries(members: string[]) {
    const res = await this.listShadowAlerts(members, "ALL", 100);
    const deliveries = (res.alerts as any[]).map((a) => ({
      id: a.outbox_id ?? a.id,
      alertId: a.id,
      channel: a.outbox_channel ?? "WHATSAPP",
      member: a.from_member,
      status: a.outbox_state ?? "HELD_SHADOW",
      entityHashPrefix12: a.entity_hash_prefix12,
      matchedRules: a.matched_rules,
      createdAt: a.created_at,
      alertMode: "HIGH_RISK_ALERT_ONLY",
      blockingEnabled: false,
    }));
    return {
      contract: "lmps-portal-deliveries-v1",
      state: deliveries.length > 0 ? "AVAILABLE" : "EMPTY",
      deliveries,
      dispatchEnabled: false,
      blockingEnabled: false,
      productionReady: false,
    };
  }
}
