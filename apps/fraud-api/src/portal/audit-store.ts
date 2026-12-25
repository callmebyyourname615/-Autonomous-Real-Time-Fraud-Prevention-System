import { createHash, randomUUID, timingSafeEqual } from "node:crypto";
import { appendFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";

export class PortalApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
  ) {
    super(code);
    this.name = "PortalApiError";
  }
}

export type PortalActor = {
  subject: string;
  role: string;
  name: string;
  organization: string;
  members: string[];
  csrfToken: string;
  isInternal: boolean;
  isAdmin: boolean;
  isBankAdmin: boolean;
  canReview: boolean;
  canApprove: boolean;
  canManageLists: boolean;
  canManageUsers: boolean;
  canManageWhatsApp: boolean;
};

export type PortalAuditEvent = {
  id: string;
  at: string;
  requestId: string;
  actor: string;
  role: string;
  organization: string;
  action: string;
  entityType: string;
  entityId: string;
  member: string;
  result: "OK" | "DENIED" | "CONFLICT" | "ERROR";
  code: string;
  reason: string;
};

export function checkCsrf(actor: PortalActor, headerToken: string | undefined): void {
  if (
    !headerToken ||
    headerToken.length !== actor.csrfToken.length ||
    !timingSafeEqual(Buffer.from(headerToken), Buffer.from(actor.csrfToken))
  ) {
    throw new PortalApiError(403, "PORTAL_CSRF_DENIED");
  }
}

export function requireReason(raw: unknown): string {
  if (typeof raw !== "string" || raw.trim().length < 2 || raw.trim().length > 256 || /[\x00-\x1f]/.test(raw)) {
    throw new PortalApiError(422, "PORTAL_REASON_REQUIRED");
  }
  return raw.trim();
}

export function assertRevision(actual: number, expected: unknown): void {
  if (typeof expected !== "number" || !Number.isInteger(expected) || expected !== actual) {
    throw new PortalApiError(409, "PORTAL_REVISION_CONFLICT");
  }
}

export function assertMemberInScope(actor: PortalActor, member: string, notFound = false): void {
  if (!actor.members.includes(member)) {
    throw new PortalApiError(notFound ? 404 : 403, notFound ? "PORTAL_NOT_FOUND" : "PORTAL_MEMBER_DENIED");
  }
}

export function payloadFingerprint(value: unknown): string {
  return createHash("sha256").update(JSON.stringify(value ?? null)).digest("hex");
}

export class PortalAuditStore {
  private readonly events: PortalAuditEvent[] = [];

  constructor(private readonly filePath?: string) {
    if (filePath && existsSync(filePath)) {
      try {
        for (const line of readFileSync(filePath, "utf8").split("\n")) {
          if (line.trim()) this.events.push(JSON.parse(line) as PortalAuditEvent);
        }
      } catch {
        // Retain clean empty memory if unreadable
      }
    }
  }

  record(entry: Omit<PortalAuditEvent, "id" | "at">): PortalAuditEvent {
    const ev: PortalAuditEvent = {
      id: `AUD-${randomUUID()}`,
      at: new Date().toISOString(),
      ...entry,
    };
    this.events.push(ev);
    if (this.events.length > 5000) this.events.shift();
    if (this.filePath) {
      mkdirSync(dirname(this.filePath), { recursive: true });
      appendFileSync(this.filePath, JSON.stringify(ev) + "\n", { encoding: "utf8", mode: 0o600 });
    }
    return ev;
  }

  list(actor: PortalActor, limit = 100): PortalAuditEvent[] {
    const filtered = actor.isInternal
      ? this.events
      : this.events.filter((e) => actor.members.includes(e.member) || e.actor === actor.subject);
    return filtered.slice(-Math.min(Math.max(limit, 1), 500)).reverse();
  }
}

export class IdempotencyLedger {
  private readonly entries = new Map<string, { fingerprint: string; response: unknown }>();

  run<T>(actor: PortalActor, commandType: string, key: unknown, payload: unknown, fn: () => T): T {
    if (typeof key !== "string" || key.trim().length < 4 || key.trim().length > 128) {
      return fn();
    }
    const composite = `${actor.subject}|${commandType}|${key.trim()}`;
    const fp = payloadFingerprint(payload);
    const prev = this.entries.get(composite);
    if (prev) {
      if (prev.fingerprint !== fp) {
        throw new PortalApiError(409, "PORTAL_IDEMPOTENCY_CONFLICT");
      }
      return prev.response as T;
    }
    const result = fn();
    this.entries.set(composite, { fingerprint: fp, response: result });
    if (this.entries.size > 2000) {
      const oldest = this.entries.keys().next().value;
      if (oldest) this.entries.delete(oldest);
    }
    return result;
  }
}

export function loadJsonFile<T>(filePath: string | undefined, fallback: () => T): T {
  if (filePath && existsSync(filePath)) {
    try {
      return JSON.parse(readFileSync(filePath, "utf8")) as T;
    } catch {
      return fallback();
    }
  }
  return fallback();
}

export function saveJsonFile(filePath: string | undefined, data: unknown): void {
  if (!filePath) return;
  mkdirSync(dirname(filePath), { recursive: true });
  writeFileSync(filePath, JSON.stringify(data, null, 2), { encoding: "utf8", mode: 0o600 });
}

export const SAFETY_ENVELOPE = {
  alertMode: "HIGH_RISK_ALERT_ONLY",
  scoringEnabled: false,
  dispatchEnabled: false,
  blockingEnabled: false,
  productionReady: false,
} as const;
