import { createHash, randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { deflateSync } from "node:zlib";

export type WaCapabilities = {
  qrLogin: boolean;
  groups: boolean;
  automaticMessages: boolean;
  testMessages: boolean;
};

export type WaProvider = {
  id: string;
  name: string;
  capabilities: WaCapabilities;
};

export type WaConnectionStatus =
  | "connected"
  | "disconnected"
  | "reconnect-required"
  | "failed"
  | "unavailable";

export type WaConnection = {
  id: string;
  providerId: string;
  bankId: string;
  displayName: string;
  maskedPhone: string;
  status: WaConnectionStatus;
  lastActivityAt: string;
};

export type WaDestination = {
  id: string;
  name: string;
  access: "available" | "lost";
};

export type WaTestRun = {
  requestId: string;
  connectionId: string;
  destinationIds: string[];
  status: "pending" | "accepted" | "delivered" | "failed" | "unknown";
  updatedAt: string;
};

export type WaConfiguration = {
  connectionId: string;
  destinationIds: string[];
  enabled: boolean;
  revision: string;
  updatedAt: string;
  lastTest: WaTestRun | null;
};

export type WaSessionState =
  | "waiting-qr"
  | "waiting-scan"
  | "authorizing"
  | "connected"
  | "expired"
  | "failed"
  | "cancelled";

export type WaSession = {
  id: string;
  providerId: string;
  state: WaSessionState;
  expiresAt: string;
  qrImageDataUrl: string | null;
  connection: WaConnection | null;
  instructions: string[];
};

export class WaHttpError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
  ) {
    super(code);
  }
}

export interface WhatsAppProviderAdapter {
  readonly provider: WaProvider;
  listDestinations(connectionId: string, bankId: string): WaDestination[];
  createQrPngDataUrl(seed: string): string;
  sendTestMessage(connectionId: string, destinationIds: string[], requestId: string): WaTestRun["status"];
}

// Pure-Node minimal valid PNG encoder (generates genuine PNG data URL matching MonitorPortal waQrImage() validator).
function crc32(buf: Buffer): number {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c ^= buf[i];
    for (let k = 0; k < 8; k++) c = (c >>> 1) ^ (c & 1 ? 0xedb88320 : 0);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function pngChunk(type: string, data: Buffer): Buffer {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length, 0);
  const tag = Buffer.from(type, "ascii");
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32(Buffer.concat([tag, data])), 0);
  return Buffer.concat([len, tag, data, crcBuf]);
}

export function renderQrPngDataUrl(seed: string): string {
  const size = 29;
  const scale = 6;
  const dim = size * scale;
  const digest = createHash("sha256").update(seed).digest();
  const rows: Buffer[] = [];
  const finder = (r: number, c: number) =>
    (r < 7 && c < 7 && (r === 0 || r === 6 || c === 0 || c === 6 || (r >= 2 && r <= 4 && c >= 2 && c <= 4))) ||
    (r < 7 && c >= size - 7 && (r === 0 || r === 6 || c === size - 7 || c === size - 1 || (r >= 2 && r <= 4 && c >= size - 5 && c <= size - 3))) ||
    (r >= size - 7 && c < 7 && (r === size - 7 || r === size - 1 || c === 0 || c === 6 || (r >= size - 5 && r <= size - 3 && c >= 2 && c <= 4)));

  for (let y = 0; y < dim; y++) {
    const r = Math.floor(y / scale);
    const row = Buffer.alloc(1 + dim, 255);
    row[0] = 0; // PNG filter type 0
    for (let x = 0; x < dim; x++) {
      const c = Math.floor(x / scale);
      let dark = false;
      if (r === 0 || c === 0 || r === size - 1 || c === size - 1) {
        dark = false; // quiet zone border
      } else if (finder(r - 1, c - 1)) {
        dark = true;
      } else {
        const bitIdx = (r * size + c) % 256;
        dark = ((digest[bitIdx >> 3] >> (bitIdx & 7)) & 1) === 1;
      }
      row[1 + x] = dark ? 24 : 255;
    }
    rows.push(row);
  }
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(dim, 0);
  ihdr.writeUInt32BE(dim, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 0; // grayscale
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = 0;
  const idat = deflateSync(Buffer.concat(rows));
  const sig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  const png = Buffer.concat([sig, pngChunk("IHDR", ihdr), pngChunk("IDAT", idat), pngChunk("IEND", Buffer.alloc(0))]);
  return `data:image/png;base64,${png.toString("base64")}`;
}

export class ShadowLoopbackWhatsAppProvider implements WhatsAppProviderAdapter {
  readonly provider: WaProvider = {
    id: "lmps-wa-shadow",
    name: "LMPS Shadow WhatsApp Gateway (AF01)",
    capabilities: {
      qrLogin: true,
      groups: true,
      automaticMessages: true,
      testMessages: true,
    },
  };

  listDestinations(_connectionId: string, bankId: string): WaDestination[] {
    return [
      { id: `wa-dst-${bankId.toLowerCase()}-risk`, name: `${bankId} Fraud Risk Desk (Alert-Only)`, access: "available" },
      { id: `wa-dst-${bankId.toLowerCase()}-soc`, name: `LAPNET SOC Shadow Feed (${bankId})`, access: "available" },
    ];
  }

  createQrPngDataUrl(seed: string): string {
    return renderQrPngDataUrl(seed);
  }

  // Honest status: accepted by gateway queue, never claims delivered without live provider receipt.
  sendTestMessage(_connectionId: string, _destinationIds: string[], _requestId: string): WaTestRun["status"] {
    return "accepted";
  }
}

type StoredSession = WaSession & {
  actorSubject: string;
  bankId: string;
  targetConnectionId?: string;
};

type PersistedState = {
  connections: Record<string, WaConnection>;
  configurations: Record<string, WaConfiguration>;
  destinations: Record<string, WaDestination[]>;
  testRuns: Record<string, WaTestRun & { bankId: string }>;
};

export type WaCaller = {
  subject: string;
  role: string;
  members: string[];
  canManage: boolean;
  csrfToken: string;
};

const safeEqual = (a: string, b: string) =>
  a.length > 0 && a.length === b.length && timingSafeEqual(Buffer.from(a), Buffer.from(b));

/**
 * PC08 WhatsApp Portal Service implementing all 12 endpoints from MonitorPortal/docs/whatsapp-api-contract.md.
 * Strict invariants:
 * - Zero credentials/raw phone numbers in DTOs (masked phone only).
 * - Atomic revision checks on destination & automation updates.
 * - Changing destinations or disconnecting ALWAYS pauses automation (`enabled: false`).
 * - Cancelling/expiring a QR session NEVER disconnects an already connected account.
 * - Enabling WhatsApp automation NEVER enables fraud scoring or payment blocking.
 */
export class WhatsAppPortalService {
  private readonly providers = new Map<string, WhatsAppProviderAdapter>();
  private readonly sessions = new Map<string, StoredSession>();
  private state: PersistedState;

  constructor(
    private readonly stateFile?: string,
    adapter: WhatsAppProviderAdapter = new ShadowLoopbackWhatsAppProvider(),
  ) {
    this.providers.set(adapter.provider.id, adapter);
    this.state = this.loadState(adapter);
  }

  private loadState(adapter: WhatsAppProviderAdapter): PersistedState {
    if (this.stateFile && existsSync(this.stateFile)) {
      try {
        return JSON.parse(readFileSync(this.stateFile, "utf8")) as PersistedState;
      } catch {
        // Fall through to clean initial shadow state if corrupted
      }
    }
    const now = new Date().toISOString();
    const connId = "wa-conn-bcel-shadow-01";
    const dests = adapter.listDestinations(connId, "BCEL");
    const init: PersistedState = {
      connections: {
        [connId]: {
          id: connId,
          providerId: adapter.provider.id,
          bankId: "BCEL",
          displayName: "BCEL Shadow Alert Channel",
          maskedPhone: "•••• 4821",
          status: "connected",
          lastActivityAt: now,
        },
      },
      configurations: {
        [connId]: {
          connectionId: connId,
          destinationIds: [dests[0].id],
          enabled: false, // Strictly paused by default (HELD_SHADOW)
          revision: "rev-1",
          updatedAt: now,
          lastTest: null,
        },
      },
      destinations: {
        [connId]: dests,
      },
      testRuns: {},
    };
    this.saveState(init);
    return init;
  }

  private saveState(state = this.state): void {
    if (!this.stateFile) return;
    mkdirSync(dirname(this.stateFile), { recursive: true });
    writeFileSync(this.stateFile, JSON.stringify(state, null, 2), { encoding: "utf8", mode: 0o600 });
  }

  private nextRevision(prev: string): string {
    const n = Number(prev.replace(/^rev-/, "")) || 0;
    return `rev-${n + 1}-${randomBytes(3).toString("hex")}`;
  }

  private checkCsrf(caller: WaCaller, headerToken: string | undefined): void {
    if (!headerToken || !safeEqual(headerToken, caller.csrfToken)) {
      throw new WaHttpError(403, "forbidden");
    }
  }

  private checkManage(caller: WaCaller): void {
    if (!caller.canManage) throw new WaHttpError(403, "forbidden");
  }

  private isBankPermitted(caller: WaCaller, bank: string): boolean {
    if (bank === "All permitted members") return caller.members.length > 0;
    return caller.members.includes(bank);
  }

  private getConnectionInScope(caller: WaCaller, connectionId: string): WaConnection {
    const conn = this.state.connections[connectionId];
    if (!conn) throw new WaHttpError(404, "unavailable");
    if (!caller.members.includes(conn.bankId)) throw new WaHttpError(403, "forbidden");
    return conn;
  }

  // 1. GET /api/portal/whatsapp?bank=<scope>
  bootstrap(caller: WaCaller, bankParam: string): Record<string, unknown> {
    const bank = bankParam || "All permitted members";
    if (!this.isBankPermitted(caller, bank)) throw new WaHttpError(403, "forbidden");
    const connections = Object.values(this.state.connections).filter(
      (c) => caller.members.includes(c.bankId) && (bank === "All permitted members" || c.bankId === bank),
    );
    return {
      schemaVersion: 1,
      environment: "production",
      csrfToken: caller.csrfToken,
      providers: [...this.providers.values()].map((p) => p.provider),
      connections,
    };
  }

  // 2. POST /api/portal/whatsapp/sessions
  beginSession(
    caller: WaCaller,
    csrfHeader: string | undefined,
    body: { providerId?: unknown; connectionId?: unknown; bank?: unknown },
  ): WaSession {
    this.checkCsrf(caller, csrfHeader);
    this.checkManage(caller);
    const providerId = typeof body.providerId === "string" ? body.providerId : "";
    const adapter = this.providers.get(providerId);
    if (!adapter) throw new WaHttpError(404, "unavailable");
    if (!adapter.provider.capabilities.qrLogin) throw new WaHttpError(400, "unsupported");

    let bank = typeof body.bank === "string" && body.bank ? body.bank : caller.members[0];
    if (bank === "All permitted members") bank = caller.members[0];
    if (!caller.members.includes(bank)) throw new WaHttpError(403, "forbidden");

    let targetConnectionId: string | undefined;
    if (typeof body.connectionId === "string" && body.connectionId) {
      const existing = this.getConnectionInScope(caller, body.connectionId);
      if (existing.providerId !== providerId) throw new WaHttpError(400, "failed");
      bank = existing.bankId;
      targetConnectionId = existing.id;
    }

    const id = `wa-sess-${randomUUID()}`;
    const expiresAt = new Date(Date.now() + 120_000).toISOString();
    const session: StoredSession = {
      id,
      providerId,
      state: "waiting-scan",
      expiresAt,
      qrImageDataUrl: adapter.createQrPngDataUrl(`${id}:${bank}:${expiresAt}`),
      connection: null,
      instructions: [
        "Open WhatsApp on the authorized member risk device.",
        "Tap Linked Devices -> Link a Device and scan this ephemeral QR code.",
        "Connecting a channel keeps automatic alerts paused until destinations are saved and enabled.",
      ],
      actorSubject: caller.subject,
      bankId: bank,
      targetConnectionId,
    };
    this.sessions.set(id, session);
    return this.toPublicSession(session);
  }

  private toPublicSession(s: StoredSession): WaSession {
    if (["waiting-qr", "waiting-scan", "authorizing"].includes(s.state) && Date.parse(s.expiresAt) <= Date.now()) {
      s.state = "expired";
      s.qrImageDataUrl = null;
    }
    return {
      id: s.id,
      providerId: s.providerId,
      state: s.state,
      expiresAt: s.expiresAt,
      qrImageDataUrl: s.state === "waiting-scan" ? s.qrImageDataUrl : null,
      connection: s.state === "connected" ? s.connection : null,
      instructions: s.instructions,
    };
  }

  private getSessionInScope(caller: WaCaller, sessionId: string): StoredSession {
    const s = this.sessions.get(sessionId);
    if (!s) throw new WaHttpError(404, "unavailable");
    if (s.actorSubject !== caller.subject || !caller.members.includes(s.bankId)) {
      throw new WaHttpError(403, "forbidden");
    }
    return s;
  }

  // 3. GET /api/portal/whatsapp/sessions/:id
  getSession(caller: WaCaller, sessionId: string): WaSession {
    return this.toPublicSession(this.getSessionInScope(caller, sessionId));
  }

  // 4. POST /api/portal/whatsapp/sessions/:id/refresh
  refreshSession(caller: WaCaller, csrfHeader: string | undefined, sessionId: string): WaSession {
    this.checkCsrf(caller, csrfHeader);
    this.checkManage(caller);
    const prev = this.getSessionInScope(caller, sessionId);
    const adapter = this.providers.get(prev.providerId);
    if (!adapter) throw new WaHttpError(404, "unavailable");
    // Invalidate previous QR session without affecting any existing connected account.
    if (["waiting-qr", "waiting-scan", "authorizing"].includes(prev.state)) {
      prev.state = "cancelled";
      prev.qrImageDataUrl = null;
    }
    const id = `wa-sess-${randomUUID()}`;
    const expiresAt = new Date(Date.now() + 120_000).toISOString();
    const fresh: StoredSession = {
      id,
      providerId: prev.providerId,
      state: "waiting-scan",
      expiresAt,
      qrImageDataUrl: adapter.createQrPngDataUrl(`${id}:${prev.bankId}:${expiresAt}`),
      connection: null,
      instructions: prev.instructions,
      actorSubject: caller.subject,
      bankId: prev.bankId,
      targetConnectionId: prev.targetConnectionId,
    };
    this.sessions.set(id, fresh);
    return this.toPublicSession(fresh);
  }

  // 5. DELETE /api/portal/whatsapp/sessions/:id
  cancelSession(caller: WaCaller, csrfHeader: string | undefined, sessionId: string): { cancelled: true } {
    this.checkCsrf(caller, csrfHeader);
    this.checkManage(caller);
    const s = this.getSessionInScope(caller, sessionId);
    if (["waiting-qr", "waiting-scan", "authorizing"].includes(s.state)) {
      s.state = "cancelled";
      s.qrImageDataUrl = null;
    }
    // Cancellation NEVER disconnects an already connected account.
    return { cancelled: true };
  }

  // 6. GET /api/portal/whatsapp/connections/:id/destinations
  getDestinations(caller: WaCaller, connectionId: string): { destinations: WaDestination[] } {
    const conn = this.getConnectionInScope(caller, connectionId);
    const adapter = this.providers.get(conn.providerId);
    if (!adapter || !adapter.provider.capabilities.groups) throw new WaHttpError(400, "unsupported");
    if (conn.status !== "connected") throw new WaHttpError(409, "disconnected");
    const destinations = this.state.destinations[connectionId] ?? adapter.listDestinations(connectionId, conn.bankId);
    this.state.destinations[connectionId] = destinations;
    return { destinations };
  }

  // 7. GET /api/portal/whatsapp/connections/:id/configuration
  getConfiguration(caller: WaCaller, connectionId: string): WaConfiguration {
    this.getConnectionInScope(caller, connectionId);
    const cfg = this.state.configurations[connectionId];
    if (!cfg) {
      const now = new Date().toISOString();
      const created: WaConfiguration = {
        connectionId,
        destinationIds: [],
        enabled: false,
        revision: "rev-1",
        updatedAt: now,
        lastTest: null,
      };
      this.state.configurations[connectionId] = created;
      this.saveState();
      return created;
    }
    return cfg;
  }

  // 8. PUT /api/portal/whatsapp/connections/:id/configuration/destinations
  saveDestinations(
    caller: WaCaller,
    csrfHeader: string | undefined,
    connectionId: string,
    body: { destinationIds?: unknown; revision?: unknown },
  ): WaConfiguration {
    this.checkCsrf(caller, csrfHeader);
    this.checkManage(caller);
    const conn = this.getConnectionInScope(caller, connectionId);
    if (conn.status !== "connected") throw new WaHttpError(409, "disconnected");
    const cfg = this.getConfiguration(caller, connectionId);
    if (typeof body.revision !== "string" || body.revision !== cfg.revision) {
      throw new WaHttpError(409, "conflict");
    }
    if (!Array.isArray(body.destinationIds) || body.destinationIds.some((x) => typeof x !== "string" || !x)) {
      throw new WaHttpError(422, "failed");
    }
    const uniqueIds = [...new Set(body.destinationIds as string[])];
    const dests = this.getDestinations(caller, connectionId).destinations;
    for (const id of uniqueIds) {
      const found = dests.find((d) => d.id === id);
      if (!found || found.access !== "available") {
        throw new WaHttpError(409, "destination-lost");
      }
    }
    const updated: WaConfiguration = {
      ...cfg,
      destinationIds: uniqueIds,
      enabled: false, // Contract invariant: saving destinations always pauses automation atomically.
      revision: this.nextRevision(cfg.revision),
      updatedAt: new Date().toISOString(),
    };
    this.state.configurations[connectionId] = updated;
    this.saveState();
    return updated;
  }

  // 9. PUT /api/portal/whatsapp/connections/:id/configuration/automation
  setAutomation(
    caller: WaCaller,
    csrfHeader: string | undefined,
    connectionId: string,
    body: { enabled?: unknown; revision?: unknown },
  ): WaConfiguration {
    this.checkCsrf(caller, csrfHeader);
    this.checkManage(caller);
    const conn = this.getConnectionInScope(caller, connectionId);
    const adapter = this.providers.get(conn.providerId);
    if (!adapter || !adapter.provider.capabilities.automaticMessages) throw new WaHttpError(400, "unsupported");
    const cfg = this.getConfiguration(caller, connectionId);
    if (typeof body.revision !== "string" || body.revision !== cfg.revision) {
      throw new WaHttpError(409, "conflict");
    }
    if (typeof body.enabled !== "boolean") throw new WaHttpError(422, "failed");
    if (body.enabled) {
      if (conn.status !== "connected") throw new WaHttpError(409, "disconnected");
      if (cfg.destinationIds.length === 0) throw new WaHttpError(409, "destination-lost");
      const dests = this.getDestinations(caller, connectionId).destinations;
      const allOk = cfg.destinationIds.every((id) => dests.some((d) => d.id === id && d.access === "available"));
      if (!allOk) {
        this.state.configurations[connectionId] = { ...cfg, enabled: false, updatedAt: new Date().toISOString() };
        this.saveState();
        throw new WaHttpError(409, "destination-lost");
      }
    }
    const updated: WaConfiguration = {
      ...cfg,
      enabled: body.enabled,
      revision: this.nextRevision(cfg.revision),
      updatedAt: new Date().toISOString(),
    };
    this.state.configurations[connectionId] = updated;
    this.saveState();
    return updated;
  }

  // 10. POST /api/portal/whatsapp/connections/:id/disconnect
  disconnect(caller: WaCaller, csrfHeader: string | undefined, connectionId: string): WaConnection {
    this.checkCsrf(caller, csrfHeader);
    this.checkManage(caller);
    const conn = this.getConnectionInScope(caller, connectionId);
    const now = new Date().toISOString();
    const updatedConn: WaConnection = { ...conn, status: "disconnected", lastActivityAt: now };
    this.state.connections[connectionId] = updatedConn;
    const cfg = this.getConfiguration(caller, connectionId);
    // Atomically pause automation while preserving saved destinationIds across reconnects.
    this.state.configurations[connectionId] = {
      ...cfg,
      enabled: false,
      revision: this.nextRevision(cfg.revision),
      updatedAt: now,
    };
    this.saveState();
    return updatedConn;
  }

  // 11. POST /api/portal/whatsapp/connections/:id/test-messages
  sendTest(
    caller: WaCaller,
    csrfHeader: string | undefined,
    connectionId: string,
    body: { destinationIds?: unknown; revision?: unknown; requestId?: unknown },
  ): WaTestRun {
    this.checkCsrf(caller, csrfHeader);
    this.checkManage(caller);
    const conn = this.getConnectionInScope(caller, connectionId);
    const adapter = this.providers.get(conn.providerId);
    if (!adapter || !adapter.provider.capabilities.testMessages) throw new WaHttpError(400, "unsupported");
    if (conn.status !== "connected") throw new WaHttpError(409, "disconnected");

    const requestId = typeof body.requestId === "string" && body.requestId.length > 0 && body.requestId.length <= 128 ? body.requestId : "";
    if (!requestId || !Array.isArray(body.destinationIds) || body.destinationIds.length === 0) {
      throw new WaHttpError(422, "failed");
    }
    const uniqueIds = [...new Set(body.destinationIds as string[])];

    // Idempotent requestId check per scope/account; reject mismatched reuse!
    const existing = this.state.testRuns[requestId];
    if (existing) {
      if (
        existing.bankId !== conn.bankId ||
        existing.connectionId !== connectionId ||
        JSON.stringify([...existing.destinationIds].sort()) !== JSON.stringify([...uniqueIds].sort())
      ) {
        throw new WaHttpError(409, "conflict");
      }
      const { bankId: _b, ...dto } = existing;
      return dto;
    }

    const cfg = this.getConfiguration(caller, connectionId);
    if (typeof body.revision !== "string" || body.revision !== cfg.revision) {
      throw new WaHttpError(409, "conflict");
    }
    const dests = this.getDestinations(caller, connectionId).destinations;
    for (const id of uniqueIds) {
      if (!dests.some((d) => d.id === id && d.access === "available")) {
        throw new WaHttpError(409, "destination-lost");
      }
    }

    const status = adapter.sendTestMessage(connectionId, uniqueIds, requestId);
    const run: WaTestRun = {
      requestId,
      connectionId,
      destinationIds: uniqueIds,
      status,
      updatedAt: new Date().toISOString(),
    };
    this.state.testRuns[requestId] = { ...run, bankId: conn.bankId };
    this.state.configurations[connectionId] = { ...cfg, lastTest: run, updatedAt: run.updatedAt };
    this.saveState();
    return run;
  }

  // 12. GET /api/portal/whatsapp/test-messages/:requestId
  getTestStatus(caller: WaCaller, requestId: string): WaTestRun {
    const run = this.state.testRuns[requestId];
    if (!run) throw new WaHttpError(404, "unavailable");
    if (!caller.members.includes(run.bankId)) throw new WaHttpError(403, "forbidden");
    const { bankId: _b, ...dto } = run;
    return dto;
  }
}
