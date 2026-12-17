// Synthetic domain fixture only; no controller registers this module.
export interface CaseActor {
  subject: string;
  member: string;
  role: string;
  expiresAt: number;
}

export interface CaseEvidence {
  id: string;
  member: string;
  kind: "REQUEST" | "ACCOUNT";
}

type CaseState = "OPEN" | "ASSIGNED" | "INVESTIGATING" | "RESOLVED" | "REOPENED";
type Command = "ASSIGN" | "INVESTIGATE" | "RESOLVE" | "REOPEN";
type CaseFields = { state: CaseState; assignee: string | null; evidenceIds: string[] };
type CaseEvent = {
  revision: number; at: string; actor: string; operation: string; reason: string;
  before: CaseFields | null; after: CaseFields;
};
export type CaseSnapshot = CaseFields & {
  id: string; member: string; revision: number; history: CaseEvent[];
};

export class CaseError extends Error {
  constructor(public readonly code: "ACCESS_DENIED" | "NOT_FOUND" | "CONFLICT" |
    "INVALID_INPUT" | "INVALID_TRANSITION" | "VERSION_CONFLICT") {
    super(code);
  }
}

const syntheticId = /^SIM-[A-Z0-9_-]{1,60}$/;
const validId = (value: unknown): value is string => typeof value === "string" && syntheticId.test(value);
const scopeKey = (member: string, id: string) => member + ":" + id;
const fields = (item: CaseSnapshot): CaseFields => ({
  state: item.state, assignee: item.assignee, evidenceIds: [...item.evidenceIds],
});

// shortcut: fixture memory only; require durable transactions and real SSO before registering APIs.
export class SyntheticCases {
  private readonly cases = new Map<string, CaseSnapshot>();
  private readonly evidence = new Map<string, CaseEvidence>();

  constructor(evidence: CaseEvidence[], private readonly now: () => number = Date.now) {
    if (!Array.isArray(evidence)) throw new CaseError("INVALID_INPUT");
    for (const entry of evidence) {
      if (!entry || !validId(entry.id) || !validId(entry.member) ||
          !["REQUEST", "ACCOUNT"].includes(entry.kind) ||
          Object.keys(entry).some(key => !["id", "member", "kind"].includes(key)) ||
          this.evidence.has(scopeKey(entry.member, entry.id))) {
        throw new CaseError("INVALID_INPUT");
      }
      this.evidence.set(scopeKey(entry.member, entry.id), { id: entry.id, member: entry.member, kind: entry.kind });
    }
  }

  private authorize(actor: CaseActor, write = false): number {
    const now = this.now();
    if (!Number.isFinite(now) || !actor || !validId(actor.subject) || !validId(actor.member) ||
        !Number.isFinite(actor.expiresAt) || actor.expiresAt <= now ||
        !(write ? ["analyst", "supervisor"] : ["analyst", "supervisor", "auditor"]).includes(actor.role)) {
      throw new CaseError("ACCESS_DENIED");
    }
    return now;
  }

  private find(actor: CaseActor, id: string): CaseSnapshot {
    const item = validId(id) ? this.cases.get(scopeKey(actor.member, id)) : undefined;
    if (!item) throw new CaseError("NOT_FOUND");
    return item;
  }

  private evidenceIds(member: string, ids: string[]): string[] {
    if (!Array.isArray(ids) || ids.length === 0 || ids.length > 50 ||
        ids.some(id => !validId(id) || !this.evidence.has(scopeKey(member, id)))) {
      throw new CaseError("INVALID_INPUT");
    }
    return [...new Set(ids)].sort();
  }

  private save(item: CaseSnapshot, actor: CaseActor, now: number, operation: string,
    reason: string, before: CaseFields | null): CaseSnapshot {
    item.revision++;
    item.history.push({ revision: item.revision, at: new Date(now).toISOString(),
      actor: actor.subject, operation, reason, before, after: fields(item) });
    this.cases.set(scopeKey(item.member, item.id), item);
    return structuredClone(item);
  }

  create(actor: CaseActor, id: string, ids: string[]): CaseSnapshot {
    const now = this.authorize(actor, true);
    if (!validId(id)) throw new CaseError("INVALID_INPUT");
    if (this.cases.has(scopeKey(actor.member, id))) throw new CaseError("CONFLICT");
    const evidenceIds = this.evidenceIds(actor.member, ids);
    if (!evidenceIds.some(key => this.evidence.get(scopeKey(actor.member, key))?.kind === "REQUEST")) {
      throw new CaseError("INVALID_INPUT");
    }
    return this.save({ id, member: actor.member, state: "OPEN", assignee: null,
      evidenceIds, revision: 0, history: [] }, actor, now, "CREATE", "SIM-REVIEW-REQUESTED", null);
  }

  get(actor: CaseActor, id: string): CaseSnapshot {
    this.authorize(actor);
    return structuredClone(this.find(actor, id));
  }

  list(actor: CaseActor): CaseSnapshot[] {
    this.authorize(actor);
    return [...this.cases.values()].filter(item => item.member === actor.member)
      .sort((a, b) => a.id.localeCompare(b.id)).map(item => structuredClone(item));
  }

  change(actor: CaseActor, id: string, revision: number, command: Command, reason: string): CaseSnapshot {
    const now = this.authorize(actor, true);
    const item = structuredClone(this.find(actor, id));
    if (revision !== item.revision) throw new CaseError("VERSION_CONFLICT");
    if (!validId(reason)) throw new CaseError("INVALID_INPUT");
    const before = fields(item);
    if (command === "ASSIGN" && ["OPEN", "REOPENED"].includes(item.state)) {
      item.state = "ASSIGNED";
      item.assignee = actor.subject;
    } else if (command === "INVESTIGATE" && item.state === "ASSIGNED" && item.assignee === actor.subject) {
      item.state = "INVESTIGATING";
    } else if (command === "RESOLVE" && item.state === "INVESTIGATING" && item.assignee === actor.subject) {
      item.state = "RESOLVED";
    } else if (command === "REOPEN" && item.state === "RESOLVED" && actor.role === "supervisor") {
      item.state = "REOPENED";
      item.assignee = null;
    } else {
      throw new CaseError("INVALID_TRANSITION");
    }
    return this.save(item, actor, now, command, reason, before);
  }

  link(actor: CaseActor, id: string, revision: number, ids: string[], reason: string): CaseSnapshot {
    const now = this.authorize(actor, true);
    const item = structuredClone(this.find(actor, id));
    if (revision !== item.revision) throw new CaseError("VERSION_CONFLICT");
    if (!validId(reason)) throw new CaseError("INVALID_INPUT");
    if (item.state === "RESOLVED" || (actor.role !== "supervisor" && item.assignee !== actor.subject)) {
      throw new CaseError("ACCESS_DENIED");
    }
    const before = fields(item);
    item.evidenceIds = this.evidenceIds(actor.member, [...new Set([...item.evidenceIds, ...this.evidenceIds(actor.member, ids)])]);
    if (item.evidenceIds.length === before.evidenceIds.length) throw new CaseError("CONFLICT");
    return this.save(item, actor, now, "LINK", reason, before);
  }
}
