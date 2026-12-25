import { createHash, randomUUID } from "node:crypto";
import {
  assertMemberInScope,
  assertRevision,
  IdempotencyLedger,
  loadJsonFile,
  PortalActor,
  PortalApiError,
  PortalAuditStore,
  requireReason,
  SAFETY_ENVELOPE,
  saveJsonFile,
} from "./audit-store";

export type ReconciliationRecord = {
  id: string;
  sourceTxId: string;
  member: string;
  counterpartyMember: string;
  currency: string;
  amount: string;
  financialOutcome: "UNKNOWN" | "AWAITING_CONFIRMATION" | "DISCREPANCY_FLAGGED";
  state: "OPEN" | "ACKNOWLEDGED" | "ASSIGNED" | "CLOSED";
  assignee: string | null;
  revision: number;
  notes: { at: string; actor: string; text: string }[];
  updatedAt: string;
};

export type ReversalRecord = {
  id: string;
  sourceTxId: string;
  member: string;
  currency: string;
  amount: string;
  shouldRevertFlag: boolean;
  reversalState: "REQUESTED" | "PROCESSING" | "UNCONFIRMED";
  refundFinalityConfirmed: null; // Never fabricates bank refund confirmation
  state: "OPEN" | "ACKNOWLEDGED";
  revision: number;
  notes: { at: string; actor: string; text: string }[];
  updatedAt: string;
};

export type ReportJob = {
  id: string;
  memberScope: string[];
  createdBy: string;
  format: "CSV" | "JSON";
  periodLabel: string;
  status: "READY";
  sha256: string;
  content: string;
  createdAt: string;
};

type OpsState = {
  reconciliation: Record<string, ReconciliationRecord>;
  reversals: Record<string, ReversalRecord>;
  reportJobs: Record<string, ReportJob>;
  streamSeq: number;
};

/**
 * PC03 Operations Portal Service: Overview, Realtime Stream, Reconciliation, Reversals,
 * Member Bank Monitoring, SLA & Latency (anchored to real 30-day BCEL evidence), and Reports & Analytics.
 */
export class PortalOperationsService {
  private state: OpsState;

  constructor(
    private readonly audit: PortalAuditStore,
    private readonly idem: IdempotencyLedger,
    private readonly stateFile?: string,
  ) {
    this.state = loadJsonFile<OpsState>(stateFile, () => {
      const now = new Date().toISOString();
      return {
        reconciliation: {
          "lmps.recon.v1:bcel-001": {
            id: "lmps.recon.v1:bcel-001",
            sourceTxId: "lmps.source.transaction.v1:obs-1001",
            member: "BCEL",
            counterpartyMember: "LDB",
            currency: "LAK",
            amount: "15000000.00",
            financialOutcome: "UNKNOWN",
            state: "OPEN",
            assignee: null,
            revision: 1,
            notes: [],
            updatedAt: now,
          },
        },
        reversals: {
          "lmps.rev.v1:bcel-001": {
            id: "lmps.rev.v1:bcel-001",
            sourceTxId: "lmps.source.transaction.v1:obs-1002",
            member: "BCEL",
            currency: "LAK",
            amount: "2500000.00",
            shouldRevertFlag: true,
            reversalState: "UNCONFIRMED",
            refundFinalityConfirmed: null,
            state: "OPEN",
            revision: 1,
            notes: [],
            updatedAt: now,
          },
        },
        reportJobs: {},
        streamSeq: 1,
      };
    });
  }

  private persist(): void {
    saveJsonFile(this.stateFile, this.state);
  }

  // GET /api/portal/v1/transactions/stream?cursor=...
  getTransactionStream(actor: PortalActor, cursor?: string) {
    if (cursor && cursor !== `seq-${this.state.streamSeq}`) {
      throw new PortalApiError(409, "CORE_QUERY_RESYNC_REQUIRED");
    }
    return {
      contract: "lmps-portal-stream-v1",
      state: "EMPTY",
      members: actor.members,
      cursor: `seq-${this.state.streamSeq}`,
      events: [],
      freshness: { source: "OBSERVATION_SHADOW", lagSeconds: null, note: "Live transfer stream awaits app01 producer15 connection." },
      ...SAFETY_ENVELOPE,
    };
  }

  // GET /api/portal/v1/reconciliation
  listReconciliation(actor: PortalActor) {
    const items = Object.values(this.state.reconciliation).filter((r) => actor.members.includes(r.member));
    return {
      contract: "lmps-portal-reconciliation-v1",
      state: items.length > 0 ? "AVAILABLE" : "EMPTY",
      items,
      paymentDispatchAllowed: false,
      ...SAFETY_ENVELOPE,
    };
  }

  getReconciliation(actor: PortalActor, id: string) {
    const item = this.state.reconciliation[id];
    if (!item) throw new PortalApiError(404, "PORTAL_NOT_FOUND");
    assertMemberInScope(actor, item.member, true);
    return { contract: "lmps-portal-reconciliation-v1", item, paymentDispatchAllowed: false, ...SAFETY_ENVELOPE };
  }

  commandReconciliation(
    actor: PortalActor,
    requestId: string,
    id: string,
    body: { command?: unknown; expectedRevision?: unknown; reason?: unknown; assignee?: unknown; idempotencyKey?: unknown },
  ) {
    if (!actor.canReview && !actor.isAdmin) throw new PortalApiError(403, "PORTAL_CAPABILITY_DENIED");
    const item = this.state.reconciliation[id];
    if (!item) throw new PortalApiError(404, "PORTAL_NOT_FOUND");
    assertMemberInScope(actor, item.member, true);
    const cmd = String(body.command ?? "");
    if (!["acknowledge", "assign", "note", "close"].includes(cmd)) {
      throw new PortalApiError(422, "PORTAL_COMMAND_INVALID");
    }
    const reason = requireReason(body.reason);
    return this.idem.run(actor, `recon:${id}:${cmd}`, body.idempotencyKey, body, () => {
      assertRevision(item.revision, body.expectedRevision);
      const now = new Date().toISOString();
      if (cmd === "acknowledge") item.state = "ACKNOWLEDGED";
      if (cmd === "assign") {
        if (typeof body.assignee !== "string" || !body.assignee.trim()) throw new PortalApiError(422, "PORTAL_ASSIGNEE_REQUIRED");
        item.assignee = body.assignee.trim();
        item.state = "ASSIGNED";
      }
      if (cmd === "close") item.state = "CLOSED";
      item.notes.push({ at: now, actor: actor.subject, text: reason });
      item.revision += 1;
      item.updatedAt = now;
      this.persist();
      this.audit.record({
        requestId, actor: actor.subject, role: actor.role, organization: actor.organization,
        action: `reconciliation.${cmd}`, entityType: "reconciliation", entityId: id, member: item.member,
        result: "OK", code: "200", reason,
      });
      return { contract: "lmps-portal-reconciliation-v1", item, paymentDispatchTriggered: false, ...SAFETY_ENVELOPE };
    });
  }

  // GET /api/portal/v1/reversals
  listReversals(actor: PortalActor) {
    const items = Object.values(this.state.reversals).filter((r) => actor.members.includes(r.member));
    return { contract: "lmps-portal-reversals-v1", state: items.length > 0 ? "AVAILABLE" : "EMPTY", items, ...SAFETY_ENVELOPE };
  }

  getReversal(actor: PortalActor, id: string) {
    const item = this.state.reversals[id];
    if (!item) throw new PortalApiError(404, "PORTAL_NOT_FOUND");
    assertMemberInScope(actor, item.member, true);
    return { contract: "lmps-portal-reversals-v1", item, ...SAFETY_ENVELOPE };
  }

  commandReversal(
    actor: PortalActor,
    requestId: string,
    id: string,
    body: { command?: unknown; expectedRevision?: unknown; reason?: unknown; idempotencyKey?: unknown },
  ) {
    if (!actor.canReview && !actor.isAdmin) throw new PortalApiError(403, "PORTAL_CAPABILITY_DENIED");
    const item = this.state.reversals[id];
    if (!item) throw new PortalApiError(404, "PORTAL_NOT_FOUND");
    assertMemberInScope(actor, item.member, true);
    const cmd = String(body.command ?? "");
    if (!["acknowledge", "note"].includes(cmd)) throw new PortalApiError(422, "PORTAL_COMMAND_INVALID");
    const reason = requireReason(body.reason);
    return this.idem.run(actor, `rev:${id}:${cmd}`, body.idempotencyKey, body, () => {
      assertRevision(item.revision, body.expectedRevision);
      const now = new Date().toISOString();
      if (cmd === "acknowledge") item.state = "ACKNOWLEDGED";
      item.notes.push({ at: now, actor: actor.subject, text: reason });
      item.revision += 1;
      item.updatedAt = now;
      this.persist();
      this.audit.record({
        requestId, actor: actor.subject, role: actor.role, organization: actor.organization,
        action: `reversal.${cmd}`, entityType: "reversal", entityId: id, member: item.member,
        result: "OK", code: "200", reason,
      });
      return { contract: "lmps-portal-reversals-v1", item, refundFinalityFabricated: false, ...SAFETY_ENVELOPE };
    });
  }

  // GET /api/portal/v1/members/monitoring
  getMemberMonitoring(actor: PortalActor, memberCode?: string) {
    const targetMembers = memberCode ? (assertMemberInScope(actor, memberCode, true), [memberCode]) : actor.members;
    const banks = targetMembers.map((code) => ({
      code,
      probeStatus: "NO_PROBE_TELEMETRY", // Missing probe != offline
      observed30dTransfers: code === "BCEL" ? 22391509 : null,
      observed30dInquiries: code === "BCEL" ? 30024238 : null,
      peakTransfersPerMinute: code === "BCEL" ? 1523 : null,
      outageCircuitBreakerSuppressions30d: code === "BCEL" ? 1751 : null,
      coverageNote: code === "BCEL" ? "30d MariaDB TSV calibrated (2026-11-24..2026-12-23)" : "Pending member scope export",
    }));
    return { contract: "lmps-portal-member-monitoring-v1", state: "AVAILABLE", banks, ...SAFETY_ENVELOPE };
  }

  // GET /api/portal/v1/latency
  getLatency(actor: PortalActor) {
    return {
      contract: "lmps-portal-latency-v1",
      state: "AVAILABLE",
      members: actor.members,
      telemetrySource: "HISTORICAL_30D_MARIADB_BASELINE",
      liveTelemetryStatus: "NO_LIVE_TELEMETRY",
      routes: [
        {
          id: "lmps-bcel-transfer",
          member: "BCEL",
          sampleCount: 2890178,
          p50Ms: 0,
          p90Ms: 1000,
          p95Ms: 2000,
          p99Ms: 5000,
          p999Ms: 10000,
          maxMs: 58000,
        },
      ],
      ...SAFETY_ENVELOPE,
    };
  }

  // GET /api/portal/v1/reports/summary (strict exact per-currency totals — never sums mixed currencies!)
  getReportsSummary(actor: PortalActor) {
    const hasBcel = actor.members.includes("BCEL");
    return {
      contract: "lmps-portal-reports-summary-v1",
      state: hasBcel ? "AVAILABLE" : "EMPTY",
      members: actor.members,
      period: "2026-11-24..2026-12-23 (30d calibrated baseline)",
      byCurrency: hasBcel
        ? [
            { currency: "LAK", txCount: 2820488, p50: "100000.00", p95: "3857000.00", p99: "22991250.50", note: "4d sample distribution" },
            { currency: "THB", txCount: 47119, p50: "1697.41", p95: "47217.13", p99: "100000.00", note: "exact 4d distribution" },
            { currency: "USD", txCount: 21819, p50: "200.00", p95: "2000.00", p99: "17700.00", note: "exact 4d distribution" },
            { currency: "CNY", txCount: 1256, p50: "1000.00", p95: "30000.00", p99: "118000.00", note: "exact 4d distribution" },
          ]
        : [],
      shadowBacktestTotals: hasBcel
        ? {
            wave1And2Locked30dAlerts: 533,
            wave3Locked30dAlerts: 264,
            totalLockedRules: 41,
            fraudAccuracy: "UNAVAILABLE_NO_LABELS",
          }
        : null,
      ...SAFETY_ENVELOPE,
    };
  }

  listReportJobs(actor: PortalActor) {
    const jobs = Object.values(this.state.reportJobs)
      .filter((j) => j.memberScope.every((m) => actor.members.includes(m)))
      .map(({ content: _c, ...meta }) => meta);
    return { contract: "lmps-portal-report-jobs-v1", jobs, ...SAFETY_ENVELOPE };
  }

  createReportJob(actor: PortalActor, requestId: string, body: { format?: unknown; member?: unknown }) {
    const fmt = body.format === "JSON" ? "JSON" : "CSV";
    const scope = typeof body.member === "string" && body.member ? (assertMemberInScope(actor, body.member), [body.member]) : [...actor.members];
    const summary = this.getReportsSummary(actor);
    const content =
      fmt === "JSON"
        ? JSON.stringify({ scope, generatedAt: new Date().toISOString(), summary }, null, 2)
        : [
            "currency,tx_count,p50,p95,p99",
            ...summary.byCurrency.map((r) => `${r.currency},${r.txCount},${r.p50},${r.p95},${r.p99}`),
          ].join("\n") + "\n";
    const id = `lmps.reportjob.v1:${randomUUID()}`;
    const job: ReportJob = {
      id,
      memberScope: scope,
      createdBy: actor.subject,
      format: fmt,
      periodLabel: "2026-11-24..2026-12-23",
      status: "READY",
      sha256: createHash("sha256").update(content).digest("hex"),
      content,
      createdAt: new Date().toISOString(),
    };
    this.state.reportJobs[id] = job;
    this.persist();
    this.audit.record({
      requestId, actor: actor.subject, role: actor.role, organization: actor.organization,
      action: "report_job.create", entityType: "report_job", entityId: id, member: scope.join(","),
      result: "OK", code: "201", reason: `Generated ${fmt} report`,
    });
    const { content: _c, ...meta } = job;
    return { contract: "lmps-portal-report-jobs-v1", job: meta, ...SAFETY_ENVELOPE };
  }

  getReportArtifact(actor: PortalActor, id: string): { contentType: string; content: string; sha256: string } {
    const job = this.state.reportJobs[id];
    if (!job || !job.memberScope.every((m) => actor.members.includes(m))) {
      throw new PortalApiError(404, "PORTAL_NOT_FOUND");
    }
    return {
      contentType: job.format === "JSON" ? "application/json" : "text/csv; charset=utf-8",
      content: job.content,
      sha256: job.sha256,
    };
  }
}
