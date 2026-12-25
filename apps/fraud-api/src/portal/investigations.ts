import { randomUUID } from "node:crypto";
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

export type PortalNotification = {
  id: string;
  member: string;
  severity: "INFO" | "WARNING" | "HIGH";
  title: string;
  body: string;
  targetPage: string;
  targetId: string | null;
  createdAt: string;
};

export type InvestigationCase = {
  id: string;
  member: string;
  title: string;
  status: "Open" | "Assigned" | "Investigating" | "Escalated" | "Resolved" | "Reopened";
  assignee: string | null;
  linkedAlerts: string[];
  revision: number;
  notes: { at: string; actor: string; visibility: "INTERNAL" | "MEMBER_SHARED"; text: string }[];
  createdAt: string;
  updatedAt: string;
};

export type FalseBlockAppeal = {
  id: string;
  member: string;
  sourceTxRef: string;
  status: "Submitted" | "In review" | "Evidence requested" | "Resolved";
  assignee: string | null;
  outcome: string | null;
  revision: number;
  notes: { at: string; actor: string; visibility: "INTERNAL" | "MEMBER_SHARED"; text: string }[];
  createdAt: string;
  updatedAt: string;
};

type InvState = {
  notifications: PortalNotification[];
  notificationReadsByActor: Record<string, string[]>;
  cases: Record<string, InvestigationCase>;
  appeals: Record<string, FalseBlockAppeal>;
};

/**
 * PC04 Investigations Portal Service: Per-user isolated Notifications, Investigation Cases (`lmps.case.inv.v1`),
 * and Member Appeals (strictly separated internal vs bank-visible notes; never mutates payment decisions).
 */
export class PortalInvestigationsService {
  private state: InvState;

  constructor(
    private readonly audit: PortalAuditStore,
    private readonly idem: IdempotencyLedger,
    private readonly stateFile?: string,
  ) {
    this.state = loadJsonFile<InvState>(stateFile, () => {
      const now = new Date().toISOString();
      return {
        notifications: [
          {
            id: "NTF-SHADOW-41",
            member: "BCEL",
            severity: "HIGH",
            title: "41 shadow rules locked & ready for review",
            body: "Wave 1+2 (33 rules) + Wave 3 (8 rules) calibrated on 52.42M BCEL rows (ALERT_ONLY, blocking disabled).",
            targetPage: "Rules & policies",
            targetId: "CAND-BCEL-W2-20261225-02",
            createdAt: now,
          },
          {
            id: "NTF-WA-HELD",
            member: "BCEL",
            severity: "INFO",
            title: "WhatsApp shadow outbox held pending approval",
            body: "AF01 outbox defaults to HELD_SHADOW until destinations and operator approval are confirmed.",
            targetPage: "WhatsApp",
            targetId: null,
            createdAt: now,
          },
        ],
        notificationReadsByActor: {},
        cases: {},
        appeals: {},
      };
    });
  }

  private persist(): void {
    saveJsonFile(this.stateFile, this.state);
  }

  // --- Notifications (isolated per actor!) ---
  listNotifications(actor: PortalActor) {
    const readIds = new Set(this.state.notificationReadsByActor[actor.subject] ?? []);
    const items = this.state.notifications
      .filter((n) => actor.members.includes(n.member))
      .map((n) => ({ ...n, read: readIds.has(n.id) }));
    return {
      contract: "lmps-portal-notifications-v1",
      unreadCount: items.filter((i) => !i.read).length,
      notifications: items,
      readingImpliesAlertAck: false,
      ...SAFETY_ENVELOPE,
    };
  }

  markNotificationsRead(actor: PortalActor, ids: unknown, read: boolean) {
    if (!Array.isArray(ids) || ids.some((x) => typeof x !== "string")) {
      throw new PortalApiError(422, "PORTAL_INPUT_INVALID");
    }
    const allowedIds = new Set(
      this.state.notifications.filter((n) => actor.members.includes(n.member)).map((n) => n.id),
    );
    const current = new Set(this.state.notificationReadsByActor[actor.subject] ?? []);
    for (const id of ids as string[]) {
      if (!allowedIds.has(id)) continue;
      if (read) current.add(id);
      else current.delete(id);
    }
    this.state.notificationReadsByActor[actor.subject] = [...current];
    this.persist();
    return this.listNotifications(actor);
  }

  // --- Investigation Cases (`lmps.case.inv.v1`) ---
  private redactCase(actor: PortalActor, c: InvestigationCase): InvestigationCase {
    if (actor.isInternal) return c;
    return { ...c, notes: c.notes.filter((n) => n.visibility === "MEMBER_SHARED") };
  }

  listCases(actor: PortalActor) {
    const cases = Object.values(this.state.cases)
      .filter((c) => actor.members.includes(c.member))
      .map((c) => this.redactCase(actor, c));
    return { contract: "lmps-portal-cases-v1", state: cases.length > 0 ? "AVAILABLE" : "EMPTY", cases, ...SAFETY_ENVELOPE };
  }

  getCase(actor: PortalActor, id: string) {
    const c = this.state.cases[id];
    if (!c) throw new PortalApiError(404, "PORTAL_NOT_FOUND");
    assertMemberInScope(actor, c.member, true);
    return { contract: "lmps-portal-cases-v1", case: this.redactCase(actor, c), ...SAFETY_ENVELOPE };
  }

  createCase(
    actor: PortalActor,
    requestId: string,
    body: { member?: unknown; title?: unknown; alertId?: unknown; reason?: unknown; idempotencyKey?: unknown },
  ) {
    if (!actor.canReview && !actor.isAdmin) throw new PortalApiError(403, "PORTAL_CAPABILITY_DENIED");
    const member = typeof body.member === "string" ? body.member : "";
    assertMemberInScope(actor, member);
    const title = typeof body.title === "string" && body.title.trim().length >= 3 && body.title.trim().length <= 160 ? body.title.trim() : "";
    if (!title) throw new PortalApiError(422, "PORTAL_TITLE_REQUIRED");
    const reason = requireReason(body.reason ?? title);
    return this.idem.run(actor, "case:create", body.idempotencyKey, body, () => {
      const now = new Date().toISOString();
      const id = `lmps.case.inv.v1:${randomUUID()}`;
      const created: InvestigationCase = {
        id,
        member,
        title,
        status: "Open",
        assignee: null,
        linkedAlerts: typeof body.alertId === "string" && body.alertId ? [body.alertId] : [],
        revision: 1,
        notes: [{ at: now, actor: actor.subject, visibility: "INTERNAL", text: reason }],
        createdAt: now,
        updatedAt: now,
      };
      this.state.cases[id] = created;
      this.persist();
      this.audit.record({
        requestId, actor: actor.subject, role: actor.role, organization: actor.organization,
        action: "case.create", entityType: "case", entityId: id, member, result: "OK", code: "201", reason,
      });
      return { contract: "lmps-portal-cases-v1", case: this.redactCase(actor, created), ...SAFETY_ENVELOPE };
    });
  }

  commandCase(
    actor: PortalActor,
    requestId: string,
    id: string,
    body: { command?: unknown; expectedRevision?: unknown; reason?: unknown; assignee?: unknown; alertId?: unknown; visibility?: unknown; idempotencyKey?: unknown },
  ) {
    if (!actor.canReview && !actor.isAdmin) throw new PortalApiError(403, "PORTAL_CAPABILITY_DENIED");
    const c = this.state.cases[id];
    if (!c) throw new PortalApiError(404, "PORTAL_NOT_FOUND");
    assertMemberInScope(actor, c.member, true);
    const cmd = String(body.command ?? "");
    if (!["assign", "start", "escalate", "resolve", "reopen", "note", "link"].includes(cmd)) {
      throw new PortalApiError(422, "PORTAL_COMMAND_INVALID");
    }
    const reason = requireReason(body.reason);
    return this.idem.run(actor, `case:${id}:${cmd}`, body.idempotencyKey, body, () => {
      assertRevision(c.revision, body.expectedRevision);
      const now = new Date().toISOString();
      if (cmd === "assign") {
        if (typeof body.assignee !== "string" || !body.assignee.trim()) throw new PortalApiError(422, "PORTAL_ASSIGNEE_REQUIRED");
        c.assignee = body.assignee.trim();
        c.status = "Assigned";
      } else if (cmd === "start") {
        c.status = "Investigating";
      } else if (cmd === "escalate") {
        c.status = "Escalated";
      } else if (cmd === "resolve") {
        c.status = "Resolved";
      } else if (cmd === "reopen") {
        if (c.status !== "Resolved") throw new PortalApiError(409, "PORTAL_INVALID_TRANSITION");
        c.status = "Reopened";
      } else if (cmd === "link" && typeof body.alertId === "string" && body.alertId) {
        if (!c.linkedAlerts.includes(body.alertId)) c.linkedAlerts.push(body.alertId);
      }
      const vis = body.visibility === "MEMBER_SHARED" ? "MEMBER_SHARED" : "INTERNAL";
      c.notes.push({ at: now, actor: actor.subject, visibility: vis, text: reason });
      c.revision += 1;
      c.updatedAt = now;
      this.persist();
      this.audit.record({
        requestId, actor: actor.subject, role: actor.role, organization: actor.organization,
        action: `case.${cmd}`, entityType: "case", entityId: id, member: c.member, result: "OK", code: "200", reason,
      });
      return { contract: "lmps-portal-cases-v1", case: this.redactCase(actor, c), ...SAFETY_ENVELOPE };
    });
  }

  // --- Member Appeals (bank-scoped, internal notes redacted from member bank staff) ---
  private redactAppeal(actor: PortalActor, a: FalseBlockAppeal): FalseBlockAppeal {
    if (actor.isInternal) return a;
    return { ...a, notes: a.notes.filter((n) => n.visibility === "MEMBER_SHARED") };
  }

  listAppeals(actor: PortalActor) {
    const appeals = Object.values(this.state.appeals)
      .filter((a) => actor.members.includes(a.member))
      .map((a) => this.redactAppeal(actor, a));
    return { contract: "lmps-portal-appeals-v1", state: appeals.length > 0 ? "AVAILABLE" : "EMPTY", appeals, ...SAFETY_ENVELOPE };
  }

  createAppeal(
    actor: PortalActor,
    requestId: string,
    body: { member?: unknown; sourceTxRef?: unknown; reason?: unknown; idempotencyKey?: unknown },
  ) {
    const member = typeof body.member === "string" ? body.member : actor.members[0];
    assertMemberInScope(actor, member);
    const ref = typeof body.sourceTxRef === "string" && body.sourceTxRef.trim().length > 0 ? body.sourceTxRef.trim() : "";
    if (!ref) throw new PortalApiError(422, "PORTAL_TX_REF_REQUIRED");
    const reason = requireReason(body.reason);
    return this.idem.run(actor, "appeal:create", body.idempotencyKey, body, () => {
      const now = new Date().toISOString();
      const id = `lmps.appeal.v1:${randomUUID()}`;
      const created: FalseBlockAppeal = {
        id,
        member,
        sourceTxRef: ref,
        status: "Submitted",
        assignee: null,
        outcome: null,
        revision: 1,
        notes: [{ at: now, actor: actor.subject, visibility: "MEMBER_SHARED", text: reason }],
        createdAt: now,
        updatedAt: now,
      };
      this.state.appeals[id] = created;
      this.persist();
      this.audit.record({
        requestId, actor: actor.subject, role: actor.role, organization: actor.organization,
        action: "appeal.create", entityType: "appeal", entityId: id, member, result: "OK", code: "201", reason,
      });
      return { contract: "lmps-portal-appeals-v1", appeal: this.redactAppeal(actor, created), ...SAFETY_ENVELOPE };
    });
  }

  commandAppeal(
    actor: PortalActor,
    requestId: string,
    id: string,
    body: { command?: unknown; expectedRevision?: unknown; reason?: unknown; visibility?: unknown; outcome?: unknown; idempotencyKey?: unknown },
  ) {
    const a = this.state.appeals[id];
    if (!a) throw new PortalApiError(404, "PORTAL_NOT_FOUND");
    assertMemberInScope(actor, a.member, true);
    const cmd = String(body.command ?? "");
    if (!["begin", "request-evidence", "resolve", "note"].includes(cmd)) {
      throw new PortalApiError(422, "PORTAL_COMMAND_INVALID");
    }
    if (cmd !== "note" && !actor.canReview && !actor.isAdmin) {
      throw new PortalApiError(403, "PORTAL_CAPABILITY_DENIED");
    }
    const reason = requireReason(body.reason);
    return this.idem.run(actor, `appeal:${id}:${cmd}`, body.idempotencyKey, body, () => {
      assertRevision(a.revision, body.expectedRevision);
      const now = new Date().toISOString();
      if (cmd === "begin") a.status = "In review";
      if (cmd === "request-evidence") a.status = "Evidence requested";
      if (cmd === "resolve") {
        a.status = "Resolved";
        a.outcome = typeof body.outcome === "string" && body.outcome.trim() ? body.outcome.trim() : "Reviewed without altering original decision";
      }
      const vis = actor.isInternal && body.visibility === "INTERNAL" ? "INTERNAL" : "MEMBER_SHARED";
      a.notes.push({ at: now, actor: actor.subject, visibility: vis, text: reason });
      a.revision += 1;
      a.updatedAt = now;
      this.persist();
      this.audit.record({
        requestId, actor: actor.subject, role: actor.role, organization: actor.organization,
        action: `appeal.${cmd}`, entityType: "appeal", entityId: id, member: a.member, result: "OK", code: "200", reason,
      });
      return { contract: "lmps-portal-appeals-v1", appeal: this.redactAppeal(actor, a), originalPaymentAltered: false, autoLabelCreated: false, ...SAFETY_ENVELOPE };
    });
  }
}
