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

export type ListEntry = {
  id: string;
  kind: "WATCH" | "RESTRICTION";
  member: string;
  entityHashPrefix12: string;
  status: "PROPOSED" | "ACTIVE" | "REVOKED";
  enforcementEnabled: false; // Watch & shadow restrictions NEVER auto-block payments
  createdBy: string;
  revision: number;
  expiresAt: string;
  history: { at: string; actor: string; action: string; reason: string }[];
};

export type ApprovalItem = {
  id: string;
  targetType: "POLICY" | "LIST_RESTRICTION" | "ACCESS_GRANT";
  targetId: string;
  member: string;
  author: string;
  status: "PENDING" | "APPROVED" | "REJECTED" | "RETURNED";
  reviewer: string | null;
  revision: number;
  summary: string;
  updatedAt: string;
};

export type SimulationJob = {
  id: string;
  policyVersion: string;
  member: string;
  datasetRef: string;
  status: "COMPLETED" | "QUEUED" | "CANCELLED";
  readOnly: true;
  summary: Record<string, unknown>;
  createdAt: string;
};

export type MemberReportBatch = {
  id: string;
  member: string;
  submittedBy: string;
  rowCount: number;
  validationState: "RECEIVED_UNVERIFIED" | "VALIDATED";
  revision: number;
  notes: { at: string; actor: string; text: string }[];
  createdAt: string;
};

export type OutcomeLabel = {
  id: string;
  member: string;
  sourceTxRef: string;
  classification: "CONFIRMED_FRAUD" | "CONFIRMED_LEGITIMATE" | "INCONCLUSIVE";
  status: "PROPOSED" | "VERIFIED" | "WITHDRAWN";
  revision: number;
  frozenDatasetsMutated: false;
  history: { at: string; actor: string; action: string; reason: string }[];
};

export type PortalUserRecord = {
  id: string;
  email: string;
  name: string;
  organization: string;
  role: string;
  status: "Pending setup" | "Active" | "Suspended";
  revision: number;
  updatedAt: string;
};

type GovState = {
  lists: Record<string, ListEntry>;
  approvals: Record<string, ApprovalItem>;
  simulations: Record<string, SimulationJob>;
  memberReports: Record<string, MemberReportBatch>;
  labels: Record<string, OutcomeLabel>;
  users: Record<string, PortalUserRecord>;
  accessGrants: { id: string; subject: string; role: string; status: string; createdAt: string }[];
};

/**
 * PC05 (Intelligence: Accounts, Relationships, Lists) +
 * PC06 (Governance: Simulations, Maker-Checker Approvals) +
 * PC07 (Learning & Admin: Member Reports, Labels, User Directory, Models, Access Grants, Audit).
 */
export class PortalGovAdminService {
  private state: GovState;

  constructor(
    private readonly audit: PortalAuditStore,
    private readonly idem: IdempotencyLedger,
    private readonly stateFile?: string,
  ) {
    this.state = loadJsonFile<GovState>(stateFile, () => {
      const now = new Date().toISOString();
      return {
        lists: {
          "lmps.list.v1:bcel-hub-watch": {
            id: "lmps.list.v1:bcel-hub-watch",
            kind: "WATCH",
            member: "BCEL",
            entityHashPrefix12: "04b0587f7345",
            status: "ACTIVE",
            enforcementEnabled: false,
            createdBy: "AN-01",
            revision: 1,
            expiresAt: "2027-01-25T00:00:00Z",
            history: [{ at: now, actor: "AN-01", action: "create", reason: "Top-1 Wave 2 P2P fan-in hub flagged for ops review (watch-only)" }],
          },
        },
        approvals: {
          "lmps.apv.v1:wave2-tuned": {
            id: "lmps.apv.v1:wave2-tuned",
            targetType: "POLICY",
            targetId: "CAND-BCEL-W2-20261225-02",
            member: "BCEL",
            author: "AN-01",
            status: "PENDING",
            reviewer: null,
            revision: 1,
            summary: "Wave 1+2 locked policy (33 rules, 533 alerts/30d on 22.39M BCEL transfers — ALERT_ONLY).",
            updatedAt: now,
          },
          "lmps.apv.v1:wave3-v2": {
            id: "lmps.apv.v1:wave3-v2",
            targetType: "POLICY",
            targetId: "CAND-BCEL-W3-20261225-02",
            member: "BCEL",
            author: "AN-01",
            status: "PENDING",
            reviewer: null,
            revision: 1,
            summary: "Wave 3 v2 locked policy (8 inquiry+graph rules, 264 alerts/30d on 52.42M BCEL rows — ALERT_ONLY).",
            updatedAt: now,
          },
        },
        simulations: {
          "lmps.sim.v1:bcel-30d-w2": {
            id: "lmps.sim.v1:bcel-30d-w2",
            policyVersion: "CAND-BCEL-W2-20261225-02",
            member: "BCEL",
            datasetRef: "mariadb-paged30._cbjm2yw (22,391,509 transfers)",
            status: "COMPLETED",
            readOnly: true,
            summary: { draftMeanPerDay: 11.57, holdoutMeanPerDay: 32.22, totalScore100Alerts: 533, fraudAccuracy: "UNAVAILABLE_NO_LABELS" },
            createdAt: now,
          },
          "lmps.sim.v1:bcel-30d-w3": {
            id: "lmps.sim.v1:bcel-30d-w3",
            policyVersion: "CAND-BCEL-W3-20261225-02",
            member: "BCEL",
            datasetRef: "mariadb-paged30._cbjm2yw (52,415,747 transfers+inquiries)",
            status: "COMPLETED",
            readOnly: true,
            summary: { draftMeanPerDay: 6.57, holdoutMeanPerDay: 14.0, totalScore100Alerts: 264, r047RefMismatches: 4, bankOutageSuppressions: 1751 },
            createdAt: now,
          },
        },
        memberReports: {},
        labels: {},
        users: {
          "USR-LA-07": { id: "USR-LA-07", email: "jamie.vale@lapnet.local", name: "Jamie Vale", organization: "LAPNET", role: "LAPNET Admin", status: "Active", revision: 1, updatedAt: now },
          "USR-SUP-02": { id: "USR-SUP-02", email: "sam.upton@lapnet.local", name: "Sam Upton", organization: "LAPNET", role: "Supervisor", status: "Active", revision: 1, updatedAt: now },
          "USR-AN-01": { id: "USR-AN-01", email: "alex.north@lapnet.local", name: "Alex North", organization: "LAPNET", role: "Analyst", status: "Active", revision: 1, updatedAt: now },
          "USR-BA-08": { id: "USR-BA-08", email: "taylor.brook@bcel.local", name: "Taylor Brook", organization: "BCEL", role: "Bank Admin", status: "Active", revision: 1, updatedAt: now },
          "USR-MB-03": { id: "USR-MB-03", email: "morgan.brook@bcel.local", name: "Morgan Brook", organization: "BCEL", role: "Member bank staff", status: "Active", revision: 1, updatedAt: now },
        },
        accessGrants: [],
      };
    });
  }

  private persist(): void {
    saveJsonFile(this.stateFile, this.state);
  }

  // --- PC05: Accounts, Relationships, Lists ---
  listAccounts(actor: PortalActor) {
    const accounts = actor.members.includes("BCEL")
      ? [
          { id: "lmps.acc.v1:BCEL:04b0587f7345", member: "BCEL", entityHashPrefix12: "04b0587f7345", mappingStatus: "UNMAPPED", observed30dWave2Alerts: 81, note: "Tokenized source representation only; not a bank balance or canonical KYC account." },
          { id: "lmps.acc.v1:BCEL:3aaf97d5e81c", member: "BCEL", entityHashPrefix12: "3aaf97d5e81c", mappingStatus: "UNMAPPED", observed30dWave3Alerts: 122, note: "High-volume inquiry gateway candidate; awaiting BCEL ops review." },
        ]
      : [];
    return { contract: "lmps-portal-accounts-v1", state: accounts.length ? "AVAILABLE" : "EMPTY", accounts, ...SAFETY_ENVELOPE };
  }

  getRelationships(actor: PortalActor) {
    return {
      contract: "lmps-portal-relationships-v1",
      state: actor.members.includes("BCEL") ? "AVAILABLE" : "EMPTY",
      members: actor.members,
      observedRequestsOnly: true,
      graphSummary30d: actor.members.includes("BCEL")
        ? { graphEdgesIndexed: 1734359, graphNodesIndexed: 1228499, bidirectionalAccounts: 29368, r041CircularHits: 0, r042LayeringHits: 0, r044DenseGroups: 0 }
        : null,
      ...SAFETY_ENVELOPE,
    };
  }

  listLists(actor: PortalActor) {
    const entries = Object.values(this.state.lists).filter((e) => actor.members.includes(e.member));
    return { contract: "lmps-portal-lists-v1", entries, autoEnforcementEnabled: false, ...SAFETY_ENVELOPE };
  }

  createListEntry(
    actor: PortalActor,
    requestId: string,
    body: { kind?: unknown; member?: unknown; entityHashPrefix12?: unknown; reason?: unknown; idempotencyKey?: unknown },
  ) {
    if (!actor.canManageLists && !actor.isAdmin) throw new PortalApiError(403, "PORTAL_CAPABILITY_DENIED");
    const kind = body.kind === "RESTRICTION" ? "RESTRICTION" : "WATCH";
    const member = typeof body.member === "string" ? body.member : "";
    assertMemberInScope(actor, member);
    const prefix = typeof body.entityHashPrefix12 === "string" && /^[0-9a-f]{12}$/.test(body.entityHashPrefix12) ? body.entityHashPrefix12 : "";
    if (!prefix) throw new PortalApiError(422, "PORTAL_ENTITY_HASH_PREFIX_INVALID");
    const reason = requireReason(body.reason);
    return this.idem.run(actor, "list:create", body.idempotencyKey, body, () => {
      const now = new Date().toISOString();
      const id = `lmps.list.v1:${randomUUID()}`;
      const entry: ListEntry = {
        id,
        kind,
        member,
        entityHashPrefix12: prefix,
        status: kind === "RESTRICTION" ? "PROPOSED" : "ACTIVE",
        enforcementEnabled: false,
        createdBy: actor.subject,
        revision: 1,
        expiresAt: new Date(Date.now() + 30 * 86400_000).toISOString(),
        history: [{ at: now, actor: actor.subject, action: "create", reason }],
      };
      this.state.lists[id] = entry;
      this.persist();
      this.audit.record({
        requestId, actor: actor.subject, role: actor.role, organization: actor.organization,
        action: "list.create", entityType: "list_entry", entityId: id, member, result: "OK", code: "201", reason,
      });
      return { contract: "lmps-portal-lists-v1", entry, ...SAFETY_ENVELOPE };
    });
  }

  commandListEntry(
    actor: PortalActor,
    requestId: string,
    id: string,
    body: { command?: unknown; expectedRevision?: unknown; reason?: unknown; idempotencyKey?: unknown },
  ) {
    if (!actor.canManageLists && !actor.isAdmin) throw new PortalApiError(403, "PORTAL_CAPABILITY_DENIED");
    const entry = this.state.lists[id];
    if (!entry) throw new PortalApiError(404, "PORTAL_NOT_FOUND");
    assertMemberInScope(actor, entry.member, true);
    const cmd = String(body.command ?? "");
    if (!["renew", "revoke"].includes(cmd)) throw new PortalApiError(422, "PORTAL_COMMAND_INVALID");
    const reason = requireReason(body.reason);
    return this.idem.run(actor, `list:${id}:${cmd}`, body.idempotencyKey, body, () => {
      assertRevision(entry.revision, body.expectedRevision);
      const now = new Date().toISOString();
      if (cmd === "revoke") entry.status = "REVOKED";
      if (cmd === "renew") entry.expiresAt = new Date(Date.now() + 30 * 86400_000).toISOString();
      entry.history.push({ at: now, actor: actor.subject, action: cmd, reason });
      entry.revision += 1;
      this.persist();
      this.audit.record({
        requestId, actor: actor.subject, role: actor.role, organization: actor.organization,
        action: `list.${cmd}`, entityType: "list_entry", entityId: id, member: entry.member, result: "OK", code: "200", reason,
      });
      return { contract: "lmps-portal-lists-v1", entry, ...SAFETY_ENVELOPE };
    });
  }

  // --- PC06: Simulations & Maker-Checker Approvals ---
  listSimulations(actor: PortalActor) {
    const sims = Object.values(this.state.simulations).filter((s) => actor.members.includes(s.member));
    return { contract: "lmps-portal-simulations-v1", simulations: sims, ...SAFETY_ENVELOPE };
  }

  listApprovals(actor: PortalActor) {
    const approvals = Object.values(this.state.approvals).filter((a) => actor.members.includes(a.member));
    return { contract: "lmps-portal-approvals-v1", approvals, ...SAFETY_ENVELOPE };
  }

  commandApproval(
    actor: PortalActor,
    requestId: string,
    id: string,
    body: { command?: unknown; expectedRevision?: unknown; reason?: unknown; idempotencyKey?: unknown },
  ) {
    if (!actor.canApprove) throw new PortalApiError(403, "PORTAL_APPROVAL_ROLE_REQUIRED");
    const apv = this.state.approvals[id];
    if (!apv) throw new PortalApiError(404, "PORTAL_NOT_FOUND");
    assertMemberInScope(actor, apv.member, true);
    // Strict Maker != Checker separation!
    if (apv.author === actor.subject) {
      this.audit.record({
        requestId, actor: actor.subject, role: actor.role, organization: actor.organization,
        action: "approval.self_approve_denied", entityType: "approval", entityId: id, member: apv.member,
        result: "DENIED", code: "403", reason: "Maker cannot approve own proposal",
      });
      throw new PortalApiError(403, "PORTAL_MAKER_CHECKER_VIOLATION");
    }
    const cmd = String(body.command ?? "");
    if (!["approve", "reject", "return"].includes(cmd)) throw new PortalApiError(422, "PORTAL_COMMAND_INVALID");
    const reason = requireReason(body.reason);
    return this.idem.run(actor, `apv:${id}:${cmd}`, body.idempotencyKey, body, () => {
      assertRevision(apv.revision, body.expectedRevision);
      apv.status = cmd === "approve" ? "APPROVED" : cmd === "reject" ? "REJECTED" : "RETURNED";
      apv.reviewer = actor.subject;
      apv.revision += 1;
      apv.updatedAt = new Date().toISOString();
      this.persist();
      this.audit.record({
        requestId, actor: actor.subject, role: actor.role, organization: actor.organization,
        action: `approval.${cmd}`, entityType: "approval", entityId: id, member: apv.member, result: "OK", code: "200", reason,
      });
      // Approval NEVER auto-activates scoring or blocking!
      return { contract: "lmps-portal-approvals-v1", approval: apv, autoActivationPerformed: false, ...SAFETY_ENVELOPE };
    });
  }

  // --- PC07: Member Reports, Labels, Users, Models, Access Grants, Audit ---
  listMemberReports(actor: PortalActor) {
    const batches = Object.values(this.state.memberReports).filter((r) => actor.members.includes(r.member));
    return { contract: "lmps-portal-member-reports-v1", batches, ...SAFETY_ENVELOPE };
  }

  createMemberReport(actor: PortalActor, requestId: string, body: { member?: unknown; rowCount?: unknown; reason?: unknown }) {
    const member = typeof body.member === "string" ? body.member : actor.members[0];
    assertMemberInScope(actor, member);
    const rowCount = typeof body.rowCount === "number" && body.rowCount >= 1 && body.rowCount <= 10000 ? Math.floor(body.rowCount) : 0;
    if (!rowCount) throw new PortalApiError(422, "PORTAL_ROW_COUNT_INVALID");
    const reason = requireReason(body.reason ?? "Member report batch uploaded");
    const id = `lmps.mrep.v1:${randomUUID()}`;
    const batch: MemberReportBatch = {
      id, member, submittedBy: actor.subject, rowCount, validationState: "RECEIVED_UNVERIFIED",
      revision: 1, notes: [{ at: new Date().toISOString(), actor: actor.subject, text: reason }],
      createdAt: new Date().toISOString(),
    };
    this.state.memberReports[id] = batch;
    this.persist();
    this.audit.record({
      requestId, actor: actor.subject, role: actor.role, organization: actor.organization,
      action: "member_report.create", entityType: "member_report", entityId: id, member, result: "OK", code: "201", reason,
    });
    return { contract: "lmps-portal-member-reports-v1", batch, ...SAFETY_ENVELOPE };
  }

  listLabels(actor: PortalActor) {
    const labels = Object.values(this.state.labels).filter((l) => actor.members.includes(l.member));
    return { contract: "lmps-portal-labels-v1", labels, ...SAFETY_ENVELOPE };
  }

  createLabel(actor: PortalActor, requestId: string, body: { member?: unknown; sourceTxRef?: unknown; classification?: unknown; reason?: unknown }) {
    if (!actor.canReview && !actor.isAdmin) throw new PortalApiError(403, "PORTAL_CAPABILITY_DENIED");
    const member = typeof body.member === "string" ? body.member : "";
    assertMemberInScope(actor, member);
    const ref = typeof body.sourceTxRef === "string" && body.sourceTxRef.trim() ? body.sourceTxRef.trim() : "";
    const cls = body.classification;
    if (!ref || (cls !== "CONFIRMED_FRAUD" && cls !== "CONFIRMED_LEGITIMATE" && cls !== "INCONCLUSIVE")) {
      throw new PortalApiError(422, "PORTAL_LABEL_INVALID");
    }
    const reason = requireReason(body.reason);
    const id = `lmps.label.v1:${randomUUID()}`;
    const label: OutcomeLabel = {
      id, member, sourceTxRef: ref, classification: cls, status: "PROPOSED", revision: 1,
      frozenDatasetsMutated: false,
      history: [{ at: new Date().toISOString(), actor: actor.subject, action: "propose", reason }],
    };
    this.state.labels[id] = label;
    this.persist();
    this.audit.record({
      requestId, actor: actor.subject, role: actor.role, organization: actor.organization,
      action: "label.propose", entityType: "label", entityId: id, member, result: "OK", code: "201", reason,
    });
    return { contract: "lmps-portal-labels-v1", label, ...SAFETY_ENVELOPE };
  }

  commandLabel(actor: PortalActor, requestId: string, id: string, body: { command?: unknown; expectedRevision?: unknown; reason?: unknown }) {
    if (!actor.canApprove && !actor.isAdmin) throw new PortalApiError(403, "PORTAL_CAPABILITY_DENIED");
    const label = this.state.labels[id];
    if (!label) throw new PortalApiError(404, "PORTAL_NOT_FOUND");
    assertMemberInScope(actor, label.member, true);
    const cmd = String(body.command ?? "");
    if (!["verify", "withdraw"].includes(cmd)) throw new PortalApiError(422, "PORTAL_COMMAND_INVALID");
    const reason = requireReason(body.reason);
    assertRevision(label.revision, body.expectedRevision);
    label.status = cmd === "verify" ? "VERIFIED" : "WITHDRAWN";
    label.revision += 1;
    label.history.push({ at: new Date().toISOString(), actor: actor.subject, action: cmd, reason });
    this.persist();
    this.audit.record({
      requestId, actor: actor.subject, role: actor.role, organization: actor.organization,
      action: `label.${cmd}`, entityType: "label", entityId: id, member: label.member, result: "OK", code: "200", reason,
    });
    return { contract: "lmps-portal-labels-v1", label, ...SAFETY_ENVELOPE };
  }

  // --- User Management (strict org isolation, self-suspension & last-admin guards!) ---
  listUsers(actor: PortalActor) {
    if (!actor.canManageUsers) throw new PortalApiError(403, "PORTAL_CAPABILITY_DENIED");
    const users = Object.values(this.state.users).filter(
      (u) => actor.isAdmin || u.organization === actor.organization,
    );
    return { contract: "lmps-portal-users-v1", users, ...SAFETY_ENVELOPE };
  }

  createUser(actor: PortalActor, requestId: string, body: { email?: unknown; name?: unknown; organization?: unknown; role?: unknown }) {
    if (!actor.canManageUsers) throw new PortalApiError(403, "PORTAL_CAPABILITY_DENIED");
    const email = typeof body.email === "string" && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(body.email) ? body.email.toLowerCase() : "";
    const name = typeof body.name === "string" && body.name.trim().length >= 2 ? body.name.trim() : "";
    const org = typeof body.organization === "string" && body.organization.trim() ? body.organization.trim() : actor.organization;
    const role = typeof body.role === "string" && body.role.trim() ? body.role.trim() : "Member bank staff";
    if (!email || !name) throw new PortalApiError(422, "PORTAL_USER_INVALID");
    if (!actor.isAdmin && org !== actor.organization) throw new PortalApiError(403, "PORTAL_ORG_SCOPE_DENIED");
    const id = `USR-${randomUUID().slice(0, 8)}`;
    const user: PortalUserRecord = {
      id, email, name, organization: org, role, status: "Pending setup", revision: 1, updatedAt: new Date().toISOString(),
    };
    this.state.users[id] = user;
    this.persist();
    this.audit.record({
      requestId, actor: actor.subject, role: actor.role, organization: actor.organization,
      action: "user.create", entityType: "user", entityId: id, member: org, result: "OK", code: "201", reason: `Created ${role}`,
    });
    return { contract: "lmps-portal-users-v1", user, ...SAFETY_ENVELOPE };
  }

  commandUser(
    actor: PortalActor,
    requestId: string,
    id: string,
    body: { command?: unknown; expectedRevision?: unknown; reason?: unknown; role?: unknown },
  ) {
    if (!actor.canManageUsers) throw new PortalApiError(403, "PORTAL_CAPABILITY_DENIED");
    const user = this.state.users[id];
    if (!user) throw new PortalApiError(404, "PORTAL_NOT_FOUND");
    if (!actor.isAdmin && user.organization !== actor.organization) throw new PortalApiError(404, "PORTAL_NOT_FOUND");
    const cmd = String(body.command ?? "");
    if (!["activate", "suspend", "reactivate", "edit"].includes(cmd)) throw new PortalApiError(422, "PORTAL_COMMAND_INVALID");
    const reason = requireReason(body.reason);
    assertRevision(user.revision, body.expectedRevision);

    // Self-suspension guard
    if (cmd === "suspend" && user.id === `USR-${actor.subject}`) {
      throw new PortalApiError(403, "PORTAL_SELF_SUSPEND_FORBIDDEN");
    }
    // Last active LAPNET Admin guard
    if (cmd === "suspend" && user.role === "LAPNET Admin") {
      const activeAdmins = Object.values(this.state.users).filter((u) => u.role === "LAPNET Admin" && u.status === "Active");
      if (activeAdmins.length <= 1) throw new PortalApiError(409, "PORTAL_LAST_ADMIN_PROTECTED");
    }

    if (cmd === "activate" || cmd === "reactivate") user.status = "Active";
    if (cmd === "suspend") user.status = "Suspended";
    if (cmd === "edit" && typeof body.role === "string" && body.role.trim()) user.role = body.role.trim();
    user.revision += 1;
    user.updatedAt = new Date().toISOString();
    this.persist();
    this.audit.record({
      requestId, actor: actor.subject, role: actor.role, organization: actor.organization,
      action: `user.${cmd}`, entityType: "user", entityId: id, member: user.organization, result: "OK", code: "200", reason,
    });
    return { contract: "lmps-portal-users-v1", user, ...SAFETY_ENVELOPE };
  }

  // --- Disabled-UI Backend Support (#models, #access, #audit) ---
  listModels() {
    return {
      contract: "lmps-portal-models-v1",
      state: "FACT_UNAVAILABLE",
      reason: "UNAVAILABLE_NO_CONFIRMED_FRAUD_LABELS",
      models: [],
      ...SAFETY_ENVELOPE,
    };
  }

  listAccessGrants(actor: PortalActor) {
    if (!actor.isInternal) throw new PortalApiError(403, "PORTAL_CAPABILITY_DENIED");
    return { contract: "lmps-portal-access-v1", grants: this.state.accessGrants, ...SAFETY_ENVELOPE };
  }

  listAuditEvents(actor: PortalActor, limit = 100) {
    return { contract: "lmps-portal-audit-v1", events: this.audit.list(actor, limit), ...SAFETY_ENVELOPE };
  }
}
